package collector

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// A new Zabbix host under a used name is another machine: its side inventories are stored although
// its scans are older than the ones of the old owner.
func TestSideInventoriesAfterNameReuse(t *testing.T) {
	ctx := context.Background()
	e := newCryptoEnv(t, nil)
	e.c.Firmware, e.c.Kmod = true, true
	send := func(id string, at time.Time) {
		e.src.values[id+"-"+KeyDpkg] = "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
		e.src.values[id+"-"+KeyCrypto] = cryptoValue(at, "")
		e.src.values[id+"-"+KeyFirmware] = firmwareValue(at, "2.17")
		e.src.values[id+"-"+KeyKmod] = kmodValue(at)
	}
	check := func(at time.Time) {
		t.Helper()
		for name, read := range map[string]func(context.Context) (map[string]string, error){
			"crypto": e.st.CryptoAgentProbeTimes, "firmware": e.st.FirmwareScanTimes, "kmod": e.st.KmodScanTimes,
		} {
			got, err := read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"crypto": store.CryptoTimeString(at), "firmware": store.FirmwareTimeString(at), "kmod": store.KmodTimeString(at)}[name]
			if got["web1"] != want {
				t.Errorf("%s: stored scan %q, want %q", name, got["web1"], want)
			}
		}
	}
	old := e.now.Add(-time.Hour)
	e.src.hosts = []zabbix.Host{{ID: "1", Name: "web1"}}
	send("1", old)
	e.once()
	check(old)

	older := e.now.Add(-5 * time.Hour)
	e.src.hosts = []zabbix.Host{{ID: "11", Name: "web1"}}
	send("11", older)
	e.once()
	check(older)
}

// A stale or unreadable OS item must not make the collector read the dpkg items of another host family.
func TestPackageSetWithoutCurrentOS(t *testing.T) {
	for name, breakOS := range map[string]func(*staleEnv){
		"stale":       func(e *staleEnv) { e.src.clocks["1-"+KeyOS] = e.now.Add(-MaxItemAge - time.Hour) },
		"unsupported": func(e *staleEnv) { e.src.unsupported = map[string]bool{"1-" + KeyOS: true} },
		"unreadable":  func(e *staleEnv) { e.src.readErr = map[string]error{"1-" + KeyOS: errors.New("api error")} },
		"garbled":     func(e *staleEnv) { e.src.values["1-"+KeyOS] = "not json" },
		"no value":    func(e *staleEnv) { delete(e.src.values, "1-"+KeyOS) },
	} {
		t.Run(name, func(t *testing.T) {
			e := rpmEnv(t)
			breakOS(e)
			h, s := e.run()
			if h.Packages != 2 || h.Upgradable != 1 {
				t.Errorf("the rpm lists must be read: packages=%d upgradable=%d\n%s", h.Packages, h.Upgradable, e.logs)
			}
			if h.OS.ID != "" || s.CoverageState == store.StateOK {
				t.Errorf("the OS stays unknown and the host not covered: %+v %s", h.OS, s.CoverageState)
			}
		})
	}
}

// An old "0" of a reboot item that stopped reporting is unknown; an old "1" stays.
func TestOldRebootValue(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		val  string
		age  time.Duration
		want *bool
	}{
		{"0", time.Minute, &no},
		{"0", RebootGrace + time.Minute, nil},
		{"0", MaxItemAge - time.Minute, nil},
		{"1", MaxItemAge - time.Minute, &yes},
	} {
		e := newStaleEnv(t)
		e.src.values["1-"+KeyReboot] = tc.val
		e.src.clocks["1-"+KeyReboot] = e.now.Add(-tc.age)
		h, _ := e.run()
		if got := h.RebootRequired; (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("value %s, age %s: reboot %v, want %v", tc.val, tc.age, got, tc.want)
		}
	}
}

// A host that moves to the list of hosts without PatchSight items is never in neither list: when the
// second write fails, the first one is not kept either.
func TestSnapshotAndUninventoriedAreOneWrite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "t.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	src := &fakeSrc{
		hosts:  []zabbix.Host{{ID: "1", Name: "web1"}, {ID: "2", Name: "web2"}},
		values: map[string]string{"1-" + KeyDpkg: "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n", "2-" + KeyDpkg: "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"},
	}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(ctx); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER fail_uninv BEFORE INSERT ON uninventoried_hosts BEGIN SELECT RAISE(ABORT, 'test'); END`); err != nil {
		t.Fatal(err)
	}
	src.noItems = map[string]bool{"2": true}
	if err := c.Once(ctx); err == nil {
		t.Fatal("the failed write must fail the refresh")
	}
	hs, err := st.ListHosts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(hs) != 2 {
		t.Errorf("the old snapshot must stay: %d hosts", len(hs))
	}
}
