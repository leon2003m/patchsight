package collector

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

const goodOrigin = "#pw-v1 dpkg-origin\n@distro\tknown\n"

type staleEnv struct {
	t    *testing.T
	st   *store.Store
	src  *fakeSrc
	c    *Collector
	logs *bytes.Buffer
	now  time.Time
}

func newStaleEnv(t *testing.T) *staleEnv {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	logs := &bytes.Buffer{}
	src := &fakeSrc{
		hosts: []zabbix.Host{{ID: "1", Name: "web1"}},
		now:   func() time.Time { return now },
		values: map[string]string{
			"1-" + KeyDpkg:           "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n",
			"1-" + KeyUpgradable:     "#pw-v1 apt-upgradable\nbash\t5\t6\t\n",
			"1-" + KeyOrigin:         goodOrigin,
			"1-" + KeyUnmanagedFiles: "#pw-v1 unmanaged-files\n",
			"1-" + KeyUnmanagedProcs: "#pw-v1 unmanaged-procs\n",
			"1-" + KeyDocker:         "#pw-v1 docker\n",
			"1-" + KeyLang:           "#pw-v1 lang\n@generated\t" + now.Format(time.RFC3339) + "\n@truncated\t0",
		},
		clocks: map[string]time.Time{},
	}
	c := &Collector{Src: src, Store: st, Log: slog.New(slog.NewTextHandler(logs, nil)), now: func() time.Time { return now }}
	return &staleEnv{t, st, src, c, logs, now}
}

func (e *staleEnv) run() (store.HostSummary, store.HostStatus) {
	e.t.Helper()
	ctx := context.Background()
	if err := e.c.Once(ctx); err != nil {
		e.t.Fatal(err)
	}
	hs, err := e.st.ListHosts(ctx)
	if err != nil || len(hs) != 1 {
		e.t.Fatalf("%+v %v", hs, err)
	}
	ss, err := e.st.HostStatus(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return hs[0], ss[0]
}

func TestStaleHealthyHostHasNone(t *testing.T) {
	e := newStaleEnv(t)
	h, s := e.run()
	if len(h.StaleItems) != 0 || len(s.StaleItems) != 0 || s.CoverageState != store.StateOK || strings.Contains(e.logs.String(), "stale") {
		t.Fatalf("%+v %+v\n%s", h, s, e.logs)
	}
}

func TestStaleAgeLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		age   time.Duration // value age; negative = in the future
		stale bool
	}{
		{"just under the limit", MaxItemAge - time.Minute, false},
		{"just over the limit", MaxItemAge + time.Minute, true},
		{"slightly in the future", -30 * time.Minute, false},
		{"far in the future", -2 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.clocks["1-"+KeyUpgradable] = e.now.Add(-tc.age)
			h, s := e.run()
			if got := slices.Equal(h.StaleItems, []string{KeyUpgradable}); got != tc.stale {
				t.Fatalf("stale=%v, want %v: %+v", got, tc.stale, h.StaleItems)
			}
			if tc.stale {
				if s.CoverageState != store.StateUnknown || h.Upgradable != 0 {
					t.Errorf("stale upgradable must not be current: %+v %d", s, h.Upgradable)
				}
				if !strings.Contains(e.logs.String(), "host=web1") || !strings.Contains(e.logs.String(), "key="+KeyUpgradable) {
					t.Errorf("warning lacks host and key:\n%s", e.logs)
				}
			} else if s.CoverageState != store.StateOK || h.Upgradable != 1 {
				t.Errorf("fresh enough: %+v", s)
			}
		})
	}
}

func TestStaleDpkgStillApplied(t *testing.T) {
	e := newStaleEnv(t)
	ctx := context.Background()
	h, s := e.run()
	if h.Packages != 1 || s.CoverageState != store.StateOK {
		t.Fatalf("%+v", h)
	}
	if err := e.st.SaveScan(ctx, "web1", "hash", "db", []store.Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	e.src.clocks["1-"+KeyDpkg] = e.now.Add(-MaxItemAge - time.Hour)
	h, s = e.run()
	if h.Packages != 1 || !slices.Equal(s.StaleItems, []string{KeyDpkg}) || s.CoverageState != store.StateUnknown {
		t.Fatalf("stale dpkg must be applied with unknown coverage: %+v %+v", h, s)
	}
	if h.VulnTotal != 1 {
		t.Errorf("known finding must stay visible: vulns=%d", h.VulnTotal)
	}
	// A fresh value clears it.
	delete(e.src.clocks, "1-"+KeyDpkg)
	_, s = e.run()
	if len(s.StaleItems) != 0 || s.CoverageState != store.StateOK {
		t.Fatalf("must recover: %+v", s)
	}
}

func TestStaleUnsupportedDpkg(t *testing.T) {
	e := newStaleEnv(t)
	e.src.unsupported = map[string]bool{"1-" + KeyDpkg: true}
	e.src.clocks["1-"+KeyDpkg] = e.now.Add(-UnsupportedGrace - time.Minute)
	h, s := e.run()
	// The history value is still used, but the item is unsupported: not covered.
	if h.Packages != 1 || !slices.Equal(s.StaleItems, []string{KeyDpkg}) || s.CoverageState != store.StateUnknown {
		t.Fatalf("%+v %+v", h, s)
	}
}

func TestStaleCoverageItemNotUsed(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOrigin] = goodOrigin + "glpi-agent\t1\tdpkg-status\n"
	h, _ := e.run()
	if h.OriginState != store.StateOK || h.OutOfDistro != 1 {
		t.Fatalf("%+v", h.Coverage)
	}
	e.src.clocks["1-"+KeyOrigin] = e.now.Add(-MaxItemAge - time.Minute)
	h, s := e.run()
	if h.OriginState != store.StateUnknown || h.OutOfDistro != 0 || !slices.Equal(s.StaleItems, []string{KeyOrigin}) || s.CoverageState != store.StateUnknown {
		t.Fatalf("stale coverage item used as current: %+v %+v", h.Coverage, s)
	}
	// Unsupported coverage item: listed too.
	delete(e.src.clocks, "1-"+KeyOrigin)
	e.src.unsupported = map[string]bool{"1-" + KeyDocker: true}
	e.src.clocks["1-"+KeyDocker] = e.now.Add(-UnsupportedGrace - time.Minute)
	_, s = e.run()
	if !slices.Equal(s.StaleItems, []string{KeyDocker}) {
		t.Fatalf("%+v", s.StaleItems)
	}
}

func TestStaleMissingValues(t *testing.T) {
	e := newStaleEnv(t)
	// dpkg without any value on an otherwise collected host: listed.
	delete(e.src.values, "1-"+KeyDpkg)
	_, s := e.run()
	if !slices.Equal(s.StaleItems, []string{KeyDpkg}) {
		t.Fatalf("missing dpkg: %+v", s.StaleItems)
	}
	// A coverage item without value is already unknown through its source
	// state: no extra entry.
	e = newStaleEnv(t)
	delete(e.src.values, "1-"+KeyOrigin)
	h, s := e.run()
	if len(s.StaleItems) != 0 || h.OriginState != store.StateUnknown || s.CoverageState != store.StateUnknown {
		t.Fatalf("%+v %+v", h.Coverage, s)
	}
	// A host with no value at all is unknown. Its package list has no Zabbix clock, so it is listed as
	// stale (the sync time must not make it look fresh), and nothing else is.
	e = newStaleEnv(t)
	e.src.values = map[string]string{}
	_, s = e.run()
	if !slices.Equal(s.StaleItems, []string{KeyDpkg}) || len(s.TruncatedItems) != 0 || s.CoverageState != store.StateUnknown {
		t.Fatalf("%+v", s)
	}
}

// A stale reboot flag (or an unsupported one) must leave the flag unknown:
// a known "false" with a newer kernel installed would mark the running
// kernel as not booted.
func TestStaleOSReleaseNotApplied(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = `{"os_type":"linux","product_name":"Debian GNU/Linux 11 (bullseye)"}`
	e.src.clocks["1-"+KeyOS] = e.now.Add(-MaxItemAge - time.Hour)
	h, s := e.run()
	if !slices.Equal(s.StaleItems, []string{KeyOS}) || s.CoverageState != store.StateUnknown || h.OS.ID != "" {
		t.Fatalf("stale OS release must stay unknown: %+v %+v", h.OS, s)
	}
}

func TestStaleRebootNotApplied(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(e *staleEnv)
	}{
		{"old value", func(e *staleEnv) { e.src.clocks["1-"+KeyReboot] = e.now.Add(-MaxItemAge - time.Hour) }},
		{"unsupported", func(e *staleEnv) { e.src.unsupported = map[string]bool{"1-" + KeyReboot: true} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.values["1-"+KeyDpkg] = "#pw-v1 dpkg\n" +
				"linux-image-6.8.0-1-generic\t6.8.0-1\tamd64\tlinux\t6.8.0-1\n" +
				"linux-image-6.8.0-2-generic\t6.8.0-2\tamd64\tlinux\t6.8.0-2\n"
			e.src.values["1-"+KeyReboot] = "0"
			tc.set(e)
			_, s := e.run()
			if !slices.Equal(s.StaleItems, []string{KeyReboot}) || s.RebootRequired != nil || s.CoverageState != store.StateUnknown {
				t.Fatalf("stale reboot must stay unknown: %+v", s)
			}
			m, err := e.st.InactiveKernels(context.Background(), "web1")
			if err != nil || len(m) != 0 {
				t.Fatalf("no build may be marked not booted: %v %v", m, err)
			}
		})
	}
}

// An item that is unsupported for a short time (agent timeout under storage
// load) keeps its last good value as long as it is younger than UnsupportedGrace.
func TestUnsupportedGrace(t *testing.T) {
	for _, key := range []string{KeyDocker, KeyUnmanagedFiles, KeyUnmanagedProcs, KeyLang, KeyOrigin, KeyDpkg, KeyUpgradable} {
		t.Run(key, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.unsupported = map[string]bool{"1-" + key: true}
			e.src.clocks["1-"+key] = e.now.Add(-time.Hour)
			h, s := e.run()
			if len(s.StaleItems) != 0 || s.CoverageState != store.StateOK || h.Packages != 1 {
				t.Fatalf("1h unsupported with a recent value must stay covered: %+v %+v", h.Coverage, s)
			}
			e.src.clocks["1-"+key] = e.now.Add(-UnsupportedGrace - time.Minute)
			_, s = e.run()
			if !slices.Equal(s.StaleItems, []string{key}) || s.CoverageState != store.StateUnknown {
				t.Fatalf("beyond the grace must be unknown: %+v", s)
			}
		})
	}
}

// No value at all: still unknown, whatever the grace.
func TestUnsupportedGraceNoValue(t *testing.T) {
	e := newStaleEnv(t)
	e.src.unsupported = map[string]bool{"1-" + KeyDocker: true}
	delete(e.src.values, "1-"+KeyDocker)
	_, s := e.run()
	if s.CoverageState != store.StateUnknown {
		t.Fatalf("unsupported without any value must be unknown: %+v", s)
	}
}

// The reboot flag (10 minute item) times out under the nightly storage load
// for one or two runs. The coverage stays ok; an old "1" stays, an old "0" is
// unknown, so no kernel build is marked not booted. A longer outage is unknown.
func TestUnsupportedGraceReboot(t *testing.T) {
	kernels := "#pw-v1 dpkg\n" +
		"linux-image-6.8.0-1-generic\t6.8.0-1\tamd64\tlinux\t6.8.0-1\n" +
		"linux-image-6.8.0-2-generic\t6.8.0-2\tamd64\tlinux\t6.8.0-2\n"
	for _, tc := range []struct {
		val  string
		want *bool
	}{{"0", nil}, {"1", new(true)}} {
		t.Run(tc.val, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.values["1-"+KeyDpkg] = kernels
			e.src.values["1-"+KeyReboot] = tc.val
			e.src.unsupported = map[string]bool{"1-" + KeyReboot: true}
			for _, age := range []time.Duration{11 * time.Minute, 21 * time.Minute, RebootGrace} {
				e.src.clocks["1-"+KeyReboot] = e.now.Add(-age)
				_, s := e.run()
				if len(s.StaleItems) != 0 || s.CoverageState != store.StateOK {
					t.Fatalf("%v unsupported with a recent value must stay covered: %+v", age, s)
				}
				if (s.RebootRequired == nil) != (tc.want == nil) || (s.RebootRequired != nil && *s.RebootRequired != *tc.want) {
					t.Fatalf("%v: reboot flag %v, want %v", age, s.RebootRequired, tc.want)
				}
				m, err := e.st.InactiveKernels(context.Background(), "web1")
				if err != nil || len(m) != 0 {
					t.Fatalf("an old flag may not mark a build not booted: %v %v", m, err)
				}
			}
			e.src.clocks["1-"+KeyReboot] = e.now.Add(-RebootGrace - time.Minute)
			_, s := e.run()
			if !slices.Equal(s.StaleItems, []string{KeyReboot}) || s.CoverageState != store.StateUnknown || s.RebootRequired != nil {
				t.Fatalf("beyond the grace must be unknown: %+v", s)
			}
		})
	}
}

// The OS release item times out for a short time: the host keeps its OS and
// its coverage. After UnsupportedGrace it is unknown.
func TestUnsupportedGraceOS(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyOS] = `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`
	e.src.unsupported = map[string]bool{"1-" + KeyOS: true}
	e.src.clocks["1-"+KeyOS] = e.now.Add(-2 * time.Hour)
	h, s := e.run()
	if len(s.StaleItems) != 0 || s.CoverageState != store.StateOK || h.OS.ID != "debian" {
		t.Fatalf("2h unsupported with a recent value must stay covered: %+v %+v", h.OS, s)
	}
	e.src.clocks["1-"+KeyOS] = e.now.Add(-UnsupportedGrace - time.Minute)
	h, s = e.run()
	if !slices.Equal(s.StaleItems, []string{KeyOS}) || s.CoverageState != store.StateUnknown || h.OS.ID != "" {
		t.Fatalf("beyond the grace must be unknown: %+v %+v", h.OS, s)
	}
}

// The night stall of the deployment feedback: on several hosts at once every
// checked item times out in the same refresh. No host leaves "ok". When the
// items stay unsupported beyond the grace, every host turns unknown.
func TestNightStallNoFlap(t *testing.T) {
	e := newStaleEnv(t)
	names := []string{"web1", "web2", "web3"}
	e.src.hosts = nil
	e.src.unsupported = map[string]bool{}
	for i, n := range names {
		id := string(rune('1' + i))
		e.src.hosts = append(e.src.hosts, zabbix.Host{ID: id, Name: n})
		for _, k := range []string{KeyDpkg, KeyUpgradable, KeyOrigin, KeyUnmanagedFiles, KeyUnmanagedProcs, KeyDocker, KeyLang} {
			e.src.values[id+"-"+k] = e.src.values["1-"+k]
		}
		e.src.values[id+"-"+KeyReboot] = "0"
		e.src.values[id+"-"+KeyOS] = `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`
	}
	ctx := context.Background()
	states := func() map[string]string {
		t.Helper()
		if err := e.c.Once(ctx); err != nil {
			t.Fatal(err)
		}
		st, err := e.st.HostStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, h := range st {
			out[h.Name] = h.CoverageState
		}
		return out
	}
	for n, st := range states() {
		if st != store.StateOK {
			t.Fatalf("before the stall %s is %s", n, st)
		}
	}
	// The stall: every item of every host fails its run; the last good values are from the run before.
	for id := range e.src.values {
		e.src.unsupported[id] = true
		e.src.clocks[id] = e.now.Add(-11 * time.Minute)
	}
	for n, st := range states() {
		if st != store.StateOK {
			t.Fatalf("one slow cycle flipped %s to %s", n, st)
		}
	}
	// A real outage: the items stay unsupported beyond the grace.
	for id := range e.src.values {
		e.src.clocks[id] = e.now.Add(-UnsupportedGrace - time.Minute)
	}
	for n, st := range states() {
		if st != store.StateUnknown {
			t.Fatalf("a long outage must be unknown, %s is %s", n, st)
		}
	}
}

// levelLog records "LEVEL message" of each log record.
type levelLog struct {
	slog.Handler
	rows *[]string
}

func (h levelLog) Handle(_ context.Context, r slog.Record) error {
	*h.rows = append(*h.rows, r.Level.String()+" "+r.Message)
	return nil
}

// A stale item warns once; while it stays stale the later cycles log at debug level; a fresh
// value ends it (one info line); a new stale value warns again.
func TestStaleWarnsOnce(t *testing.T) {
	e := newStaleEnv(t)
	rows := &[]string{}
	e.c.Log = slog.New(levelLog{slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}), rows})
	const msg = "inventory item stale, host not fully covered"
	count := func(want string) int {
		n := 0
		for _, r := range *rows {
			if r == want {
				n++
			}
		}
		return n
	}
	old := e.now.Add(-MaxItemAge - time.Hour)
	e.src.clocks["1-"+KeyUpgradable] = old
	e.run()
	if count("WARN "+msg) != 1 {
		t.Fatalf("first cycle: %q", *rows)
	}
	*rows = nil
	e.run()
	if count("WARN "+msg) != 0 || count("DEBUG "+msg) != 1 {
		t.Fatalf("second cycle must log at debug: %q", *rows)
	}
	*rows = nil
	delete(e.src.clocks, "1-"+KeyUpgradable)
	e.run()
	if count("WARN "+msg) != 0 || count("INFO "+msg+": recovered") != 1 {
		t.Fatalf("recovery cycle: %q", *rows)
	}
	*rows = nil
	e.src.clocks["1-"+KeyUpgradable] = old
	e.run()
	if count("WARN "+msg) != 1 {
		t.Fatalf("after recovery: %q", *rows)
	}
}

func TestRejectedUpdateRowsAreUnknown(t *testing.T) {
	e := newStaleEnv(t)
	for _, rows := range []string{"broken\n", "bash\t5\t6\t\nbroken\n"} {
		e.src.values["1-"+KeyUpgradable] = "#pw-v1 apt-upgradable\n" + rows
		h, s := e.run()
		if h.UpdatesKnown() || !slices.Contains(h.TruncatedItems, KeyUpgradable) || s.Upgradable != nil || s.CoverageState != store.StateUnknown {
			t.Fatalf("rejected update row was counted as a complete list: %+v %+v", h, s)
		}
	}
	e.src.values["1-"+KeyUpgradable] = "#pw-v1 apt-upgradable\n"
	if h, s := e.run(); !h.UpdatesKnown() || s.Upgradable == nil || *s.Upgradable != 0 {
		t.Fatalf("valid empty update list: %+v %+v", h, s)
	}
}

// A rejected row of any package manager makes the update count unknown and is logged.
func TestRejectedUpdateRowsOfEveryManager(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  func(*testing.T) *staleEnv
		key  string // the Zabbix item of the value
		val  string
	}{
		{"apt", newStaleEnv, KeyUpgradable, "#pw-v1 apt-upgradable\nbash\t5\t6\t\n@invalid\n"},
		{"rpm", rpmEnv, KeyRpmUpdates, rpmUpdates + "bad name\t1\t2\tbaseos\n"},
		{"rpm no arch names", rpmEnv, KeyRpmUpdates, rpmUpdates + "bash:i686\t1\t2\tbaseos\n"},
		{"pacman", newArchEnv, KeyPacmanUpgradable, archUpgrade + "@invalid\n"},
		{"apk", newAlpineEnv, KeyApkUpgradable, alpineUpgrade + "@invalid\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tc.env(t)
			e.src.values["1-"+tc.key] = tc.val
			h, s := e.run()
			if h.UpdatesKnown() || !slices.Contains(h.TruncatedItems, KeyUpgradable) || s.Upgradable != nil || s.CoverageState != store.StateUnknown {
				t.Fatalf("rejected update row was counted as a complete list: %+v %+v", h, s)
			}
			if !strings.Contains(e.logs.String(), "update list has rows that could not be read") || !strings.Contains(e.logs.String(), "key="+tc.key) {
				t.Errorf("no log line for the rejected row:\n%s", e.logs)
			}
		})
	}
}

// "name:arch" is a normal apt row: the count stays known.
func TestAptForeignArchRowIsAccepted(t *testing.T) {
	e := newStaleEnv(t)
	e.src.values["1-"+KeyUpgradable] = "#pw-v1 apt-upgradable\nbash\t5\t6\t\nlibfoo:i386\t1\t2\ttrixie-security\n"
	h, s := e.run()
	if !h.UpdatesKnown() || h.Upgradable != 2 || s.Upgradable == nil || *s.Upgradable != 2 || s.CoverageState != store.StateOK {
		t.Fatalf("%+v %+v", h, s)
	}
	a, err := e.st.HostApt(context.Background(), "web1")
	if err != nil || a.Candidates["libfoo"] != "2" || !slices.Equal(a.ForeignNames["libfoo"], []string{"libfoo:i386"}) {
		t.Fatalf("%+v %v", a, err)
	}
}
