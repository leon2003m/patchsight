package collector

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

type fakeSrc struct {
	hosts  []zabbix.Host
	values map[string]string // item id -> value
	// item ids whose last agent run failed: the old history value is still there
	unsupported map[string]bool
	err         error
	// clocks: item id -> when Zabbix recorded the value; default = now
	clocks map[string]time.Time
	now    func() time.Time // default time.Now
	// noItems: host ids that have none of the requested items defined in Zabbix.
	noItems map[string]bool
	// osOnly: host ids that only have the OS item (not a PatchSight key).
	osOnly map[string]bool
	// readErr: item id -> error of the history read of that item.
	readErr map[string]error
	// readErrAll: error of every history read.
	readErrAll error
}

func (f *fakeSrc) Hosts(context.Context) ([]zabbix.Host, error) { return f.hosts, f.err }
func (f *fakeSrc) Items(_ context.Context, ids, keys []string) ([]zabbix.Item, error) {
	var out []zabbix.Item
	for _, h := range ids {
		if f.noItems[h] {
			continue
		}
		for i, k := range keys {
			if f.osOnly[h] && k != KeyOS {
				continue
			}
			state := "0"
			if f.unsupported[h+"-"+k] {
				state = "1"
			}
			out = append(out, zabbix.Item{ID: h + "-" + k, HostID: h, Key: k, ValueType: "4", State: state})
			_ = i
		}
	}
	return out, nil
}
func (f *fakeSrc) LatestValue(_ context.Context, it zabbix.Item) (string, time.Time, bool, error) {
	if f.readErrAll != nil {
		return "", time.Time{}, false, f.readErrAll
	}
	if err := f.readErr[it.ID]; err != nil {
		return "", time.Time{}, false, err
	}
	v, ok := f.values[it.ID]
	at := time.Now()
	if f.now != nil {
		at = f.now()
	}
	if f.unsupported[it.ID] {
		at = at.Add(-UnsupportedGrace - time.Minute) // a long-dead item, unless a test sets a clock
	}
	if c, has := f.clocks[it.ID]; has {
		at = c
	}
	return v, at, ok, nil
}

func TestOnce(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src := &fakeSrc{
		hosts: []zabbix.Host{
			{ID: "1", Name: "web1", Groups: []string{"Linux"}},
			{ID: "2", Name: "other", Groups: []string{"Windows"}},
			{ID: "3", Name: "bad name; rm", Groups: []string{"Linux"}},
		},
		values: map[string]string{
			"1-" + KeyDpkg:           "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\nBAD LINE\n",
			"1-" + KeyReboot:         "1",
			"1-" + KeyDocker:         "no header",
			"1-" + KeyOS:             `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`,
			"1-" + KeyUpgradable:     "#pw-v1 apt-upgradable\nbash\t5\t6\t\n",
			"1-" + KeyOrigin:         "#pw-v1 dpkg-origin\n@distro\tknown\nglpi-agent\t1.21-1\tdpkg-status\n",
			"1-" + KeyUnmanagedFiles: "#pw-v1 unmanaged-files\n",
			"1-" + KeyUnmanagedProcs: "garbage",
		},
	}
	c := &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, _ := st.ListHosts(context.Background())
	// "bad name; rm" is collected under a safe name; the Windows host is out of scope.
	if len(hs) != 2 || hs[0].Name != "bad-name-rm" || hs[0].ZabbixName != "bad name; rm" || hs[1].Name != "web1" {
		t.Fatalf("%+v", hs)
	}
	h := hs[1]
	if h.Packages != 1 || h.Upgradable != 1 || h.Containers != 0 || h.RebootRequired == nil || !*h.RebootRequired {
		t.Errorf("%+v", h)
	}
	if h.OS.ID != "debian" || h.OS.Version != "12" || h.OS.Pretty != "Debian GNU/Linux 12 (bookworm)" {
		t.Errorf("os=%+v", h.OS)
	}
	if h.OriginState != store.StateOK || h.OutOfDistro != 1 || h.FilesState != store.StateOK || h.UnmanagedFiles != 0 {
		t.Errorf("coverage: %+v", h.Coverage)
	}
	if h.ProcsState != store.StateUnknown { // rejected item = unknown, not empty
		t.Errorf("procs: %+v", h.Coverage)
	}
	if h.Rejected != 3 { // one bad dpkg line + docker item without header + procs item without header
		t.Errorf("rejected=%d", h.Rejected)
	}
	// An unsupported coverage item keeps its stale history value: it must read as unknown.
	src.unsupported = map[string]bool{"1-" + KeyOrigin: true}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, _ = st.ListHosts(context.Background())
	if hs[1].OriginState != store.StateUnknown || hs[1].OutOfDistro != 0 {
		t.Errorf("unsupported item shown as current: %+v", hs[1].Coverage)
	}
	// API failure keeps the old snapshot.
	src.err = errors.New("down")
	if err := c.Once(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if hs, _ := st.ListHosts(context.Background()); len(hs) != 2 {
		t.Error("snapshot lost")
	}
}

func TestOnceLang(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	item := func(at time.Time) string {
		return "#pw-v1 lang\n@generated\t" + at.Format(time.RFC3339) + "\n@truncated\t0\n" +
			"pypi\trequests\t2.25.1\t/home/u/venv/lib/python3.11/site-packages/requests-2.25.1.dist-info/METADATA\t1\n"
	}
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1"}},
		values: map[string]string{"1-" + KeyLang: item(now.Add(-time.Hour))},
		now:    func() time.Time { return now },
	}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return now }}
	ctx := context.Background()
	state := func() (string, int) {
		if err := c.Once(ctx); err != nil {
			t.Fatal(err)
		}
		d, _, err := st.GetHost(ctx, "web1")
		if err != nil {
			t.Fatal(err)
		}
		return d.Lang.State, len(d.Lang.Packages)
	}
	if s, n := state(); s != store.StateOK || n != 1 {
		t.Fatalf("fresh item: state=%s packages=%d", s, n)
	}
	// An empty but fresh list is "none found", not unknown.
	src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + now.Format(time.RFC3339) + "\n@truncated\t0"
	if s, n := state(); s != store.StateOK || n != 0 {
		t.Fatalf("empty item: state=%s packages=%d", s, n)
	}
	// Too old, unsupported (stale history value), rejected and missing are all unknown.
	src.values["1-"+KeyLang] = item(now.Add(-MaxLangAge - time.Hour))
	if s, n := state(); s != store.StateUnknown || n != 0 {
		t.Fatalf("old item: state=%s packages=%d", s, n)
	}
	src.values["1-"+KeyLang] = item(now)
	src.unsupported = map[string]bool{"1-" + KeyLang: true}
	if s, _ := state(); s != store.StateUnknown {
		t.Fatalf("unsupported item: state=%s", s)
	}
	src.unsupported = nil
	src.values["1-"+KeyLang] = "garbage"
	if s, _ := state(); s != store.StateUnknown {
		t.Fatalf("rejected item: state=%s", s)
	}
	delete(src.values, "1-"+KeyLang)
	if s, _ := state(); s != store.StateUnknown {
		t.Fatalf("missing item: state=%s", s)
	}
}

func TestOnceTruncatedDpkgIsNotCovered(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	good := "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
	cut := good + strings.Repeat("x", inventory.TruncatedAtBytes-len(good))
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1", Groups: []string{"Linux"}}},
		values: map[string]string{"1-" + KeyDpkg: good},
	}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ctx := context.Background()
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	hs, _ := st.ListHosts(ctx)
	if len(hs[0].TruncatedItems) != 0 || hs[0].Packages != 1 {
		t.Fatalf("complete value: %+v", hs[0])
	}
	src.values["1-"+KeyDpkg] = cut
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	hs, _ = st.ListHosts(ctx)
	if h := hs[0]; len(h.TruncatedItems) != 1 || h.TruncatedItems[0] != KeyDpkg || h.Packages != 0 || !h.CoverageUnknown() {
		t.Fatalf("cut value must be flagged, no inventory: %+v", h)
	}
	status, err := st.HostStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status[0].CoverageState != store.StateUnknown || len(status[0].TruncatedItems) != 1 {
		t.Fatalf("status must be unknown with the item named: %+v", status[0])
	}
	src.values["1-"+KeyDpkg] = good
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	hs, _ = st.ListHosts(ctx)
	if len(hs[0].TruncatedItems) != 0 || hs[0].Packages != 1 {
		t.Fatalf("must recover: %+v", hs[0])
	}
}

func TestOnceStoresHostIPs(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	src := &fakeSrc{hosts: []zabbix.Host{
		{ID: "1", Name: "web1", IPs: []netip.Addr{netip.MustParseAddr("10.1.0.5"), netip.MustParseAddr("2001:db8::1")}},
		{ID: "2", Name: "web2"},
	}, values: map[string]string{}}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, err := st.ListHosts(context.Background())
	if err != nil || len(hs) != 2 {
		t.Fatal(hs, err)
	}
	if len(hs[0].IPs) != 2 || hs[0].IPs[0] != "10.1.0.5" || len(hs[1].IPs) != 0 {
		t.Errorf("ips: %v %v", hs[0].IPs, hs[1].IPs)
	}
}
