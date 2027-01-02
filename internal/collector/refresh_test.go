package collector

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func healthyHosts() []zabbix.Host {
	return []zabbix.Host{{ID: "1", Name: "web1", Groups: []string{"Linux"}}}
}

func newRefreshCollector(t *testing.T, src *fakeSrc) (*Collector, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, st
}

func TestRefreshStateRecorded(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: healthyHosts()}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.RefreshState(ctx)
	if rs.Failed || rs.LastOK.IsZero() {
		t.Fatalf("after success: %+v", rs)
	}
	// Zabbix down: failed with a fixed reason, never the error text; the snapshot stays, last_ok is kept.
	src.err = errors.New("secret-token-123 leaked in error")
	if err := c.Once(ctx); err == nil {
		t.Fatal("expected error")
	}
	rs2, _ := st.RefreshState(ctx)
	if !rs2.Failed || rs2.Reason != store.ReasonZabbix || !rs2.LastOK.Equal(rs.LastOK) {
		t.Fatalf("after error: %+v", rs2)
	}
	if strings.Contains(rs2.Reason, "secret") {
		t.Error("error text in reason")
	}
	if n, _ := st.HostCount(ctx); n != 1 {
		t.Error("snapshot lost")
	}
	src.err = nil
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if rs, _ = st.RefreshState(ctx); rs.Failed || rs.Reason != "" {
		t.Errorf("not recovered: %+v", rs)
	}
}

func TestZeroHostGuard(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: healthyHosts()}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	// Zero hosts (token lost its permissions): the inventory is kept, the refresh fails with its own reason.
	src.hosts = nil
	if err := c.Once(ctx); !errors.Is(err, errZeroHosts) {
		t.Fatalf("err=%v", err)
	}
	rs, _ := st.RefreshState(ctx)
	if !rs.Failed || rs.Reason != store.ReasonZeroHosts || rs.LastOK.IsZero() {
		t.Fatalf("%+v", rs)
	}
	if n, _ := st.HostCount(ctx); n != 1 {
		t.Fatal("inventory wiped by a zero-host refresh")
	}
	// A host group that matches nothing is the same case.
	src.hosts = healthyHosts()
	c.HostGroups = []string{"Nope"}
	if err := c.Once(ctx); !errors.Is(err, errZeroHosts) {
		t.Fatalf("group filter: %v", err)
	}
	// Zero hosts for longer than 24 hours (and much longer): still failed, still not wiped.
	for _, d := range []time.Duration{25 * time.Hour, 30 * 24 * time.Hour} {
		now := time.Now().Add(d)
		c.now = func() time.Time { return now }
		if err := c.Once(ctx); !errors.Is(err, errZeroHosts) {
			t.Fatalf("after %v: %v", d, err)
		}
		if n, _ := st.HostCount(ctx); n != 1 {
			t.Fatalf("wiped after %v", d)
		}
		if rs, _ = st.RefreshState(ctx); !rs.Failed || rs.Reason != store.ReasonZeroHosts {
			t.Fatalf("after %v: %+v", d, rs)
		}
	}
	// Hosts are back: recovered.
	c.HostGroups = nil
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if rs, _ = st.RefreshState(ctx); rs.Failed {
		t.Errorf("not recovered: %+v", rs)
	}
}

// Zero hosts on an empty database (first start) is a failed refresh too, so
// the inventory-failing alarm fires and stays.
func TestZeroHostsOnEmptyStoreFails(t *testing.T) {
	ctx := context.Background()
	c, st := newRefreshCollector(t, &fakeSrc{})
	if err := c.Once(ctx); !errors.Is(err, errZeroHosts) {
		t.Fatalf("err=%v", err)
	}
	rs, _ := st.RefreshState(ctx)
	if !rs.Failed || rs.Reason != store.ReasonZeroHosts || !rs.LastOK.IsZero() {
		t.Errorf("%+v", rs)
	}
	if n, _ := st.HostCount(ctx); n != 0 {
		t.Errorf("hosts=%d", n)
	}
}

func TestInvalidZabbixNamesAreCollectedUnderSafeNames(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{
		hosts: []zabbix.Host{
			{ID: "1", Name: "web1", Groups: []string{"Linux"}},
			{ID: "10084", Name: "Zabbix server", Groups: []string{"Linux"}},
			{ID: "77", Name: "<b>x</b>", Groups: []string{"Other"}},
		},
		values: map[string]string{"10084-" + KeyDpkg: "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"},
	}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	rs, _ := st.RefreshState(ctx)
	if rs.SkippedCount != 0 || len(rs.SkippedIDs) != 0 || rs.Failed {
		t.Fatalf("%+v", rs)
	}
	if n, _ := st.HostCount(ctx); n != 3 {
		t.Errorf("hosts=%d, want 3", n)
	}
	d, ok, err := st.GetHost(ctx, "Zabbix-server")
	if err != nil || !ok {
		t.Fatalf("Zabbix-server: ok=%v err=%v", ok, err)
	}
	if d.ZabbixName != "Zabbix server" || len(d.PackageList) != 1 {
		t.Errorf("zabbix name %q, packages %d", d.ZabbixName, len(d.PackageList))
	}
	if d, _, _ := st.GetHost(ctx, "web1"); d.ZabbixName != "" {
		t.Errorf("unchanged name must not carry a Zabbix name: %q", d.ZabbixName)
	}
	hs, _ := st.HostStatus(ctx)
	for _, h := range hs {
		if h.Name == "Zabbix-server" && h.ZabbixName != "Zabbix server" {
			t.Errorf("status: %+v", h)
		}
	}
	// Group scope still applies.
	c.HostGroups = []string{"Linux"}
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if n, _ := st.HostCount(ctx); n != 2 {
		t.Errorf("group scope: hosts=%d, want 2", n)
	}
}

func TestSafeHostName(t *testing.T) {
	cases := []struct{ in, id, want string }{
		{"web1", "1", "web1"},
		{"Zabbix server", "10084", "Zabbix-server"},
		{"a  b\t--c", "2", "a-b-c"},
		{"...hidden", "3", "hidden"},
		{"-_.x", "3", "x"},
		{"", "4", "zabbix-4"},
		{"   ", "5", "zabbix-5"},
		{"äöü", "6", "zabbix-6"},
		{"<script>", "7", "script-"},
		{"srv ü1", "8", "srv-1"},
		{strings.Repeat("a", 200), "9", strings.Repeat("a", 128)},
		{strings.Repeat("a b", 100), "9", strings.Repeat("a-b", 100)[:128]},
	}
	for _, tc := range cases {
		got := SafeHostName(tc.in, tc.id)
		if got != tc.want {
			t.Errorf("SafeHostName(%q)=%q, want %q", tc.in, got, tc.want)
		}
		if !hostNameRe.MatchString(got) {
			t.Errorf("SafeHostName(%q)=%q does not match hostNameRe", tc.in, got)
		}
	}
}

func hostNames(t *testing.T, hosts []zabbix.Host) map[string]string {
	t.Helper()
	out, skipped := assignNames(hosts)
	if len(skipped) != 0 {
		t.Fatalf("skipped %v", skipped)
	}
	m := map[string]string{}
	for _, n := range out {
		if !hostNameRe.MatchString(n.Name) {
			t.Errorf("%q does not match", n.Name)
		}
		m[n.Host.ID] = n.Name
	}
	if len(m) != len(hosts) {
		t.Errorf("names not unique: %v", m)
	}
	return m
}

func TestNameCollisionsAreDeterministic(t *testing.T) {
	sets := [][]zabbix.Host{
		{{ID: "1", Name: "a b"}, {ID: "2", Name: "a-b"}},
		{{ID: "5", Name: "x y"}, {ID: "6", Name: "x  y"}, {ID: "7", Name: "x/y"}},
		{{ID: "5", Name: "x y"}, {ID: "6", Name: "x-y"}, {ID: "7", Name: "x/y"}, {ID: "8", Name: "!"}, {ID: "9", Name: "?"}},
		{{ID: "3", Name: strings.Repeat("a", 127) + " b"}, {ID: "4", Name: strings.Repeat("a", 127) + "-b"}, {ID: "5", Name: strings.Repeat("a", 127) + "-c"}},
	}
	for i, set := range sets {
		want := hostNames(t, set)
		// every permutation of the input gives the same names
		perm := slices.Clone(set)
		for r := 0; r < len(set); r++ {
			perm = append(perm[1:], perm[0])
			got := hostNames(t, perm)
			if !maps.Equal(got, want) {
				t.Errorf("set %d: order changed the result: %v vs %v", i, got, want)
			}
		}
		slices.Reverse(perm)
		if got := hostNames(t, perm); !maps.Equal(got, want) {
			t.Errorf("set %d reversed: %v vs %v", i, got, want)
		}
	}
	m := hostNames(t, sets[0])
	if m["2"] != "a-b" || m["1"] != "a-b-z1" {
		t.Errorf("valid name must win: %v", m)
	}
	m = hostNames(t, sets[1])
	if m["5"] != "x-y-z5" || m["6"] != "x-y-z6" || m["7"] != "x-y-z7" {
		t.Errorf("derived collisions: %v", m)
	}
	m = hostNames(t, sets[2])
	if m["8"] != "zabbix-8" || m["9"] != "zabbix-9" {
		t.Errorf("%v", m)
	}
}

func TestUnusableHostIsSkippedAndCounted(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: []zabbix.Host{{ID: "1", Name: "web1"}, {ID: "x", Name: "bad id"}}}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if rs, _ := st.RefreshState(ctx); rs.SkippedCount != 1 {
		t.Errorf("%+v", rs)
	}
}

func TestZeroHostGuardWithParkedHost(t *testing.T) {
	ctx := context.Background()
	src := &fakeSrc{hosts: uninvHosts()}
	c, st := newRefreshCollector(t, src)
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.ParkHost(ctx, store.AllScope, "admin", "web1", "off"); err != nil {
		t.Fatal(err)
	}
	src.hosts = src.hosts[:1]
	if err := c.Once(ctx); !errors.Is(err, errZeroHosts) {
		t.Fatalf("only parked host visible: %v", err)
	}
	if rs, err := st.RefreshState(ctx); err != nil || rs.Reason != store.ReasonZeroHosts {
		t.Fatalf("refresh: %+v %v", rs, err)
	}
	if n, err := st.HostCount(ctx); err != nil || n != 3 {
		t.Fatalf("inventory lost: %d %v", n, err)
	}
	for _, h := range uninvHosts()[1:] {
		if err := st.ParkHost(ctx, store.AllScope, "admin", h.Name, "off"); err != nil {
			t.Fatal(err)
		}
	}
	src.hosts = uninvHosts()
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := st.HostCount(ctx); err != nil || n != 0 {
		t.Fatalf("all parked: %d %v", n, err)
	}
}
