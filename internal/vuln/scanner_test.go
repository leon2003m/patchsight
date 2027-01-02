package vuln

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

type fakeEngine struct {
	db   DBStatus
	fail bool
	out  []store.Finding
	n    int
	// report facts besides the findings
	rejected       int
	capped         bool
	eosl           bool
	unknownRelease bool // the canary finds no data for the release
	canaryErr      error
	canaries       int
}

func (f *fakeEngine) DBStatus() DBStatus { return f.db }
func (f *fakeEngine) Scan(_ context.Context, sbom []byte) (Report, error) {
	f.n++
	if f.fail {
		return Report{}, errors.New("trivy exploded")
	}
	return Report{Findings: f.out, Rejected: f.rejected, Capped: f.capped, EOSL: f.eosl, OSFamily: "debian", OSName: "12", Sections: 1}, nil
}
func (f *fakeEngine) ReleaseKnown(_ context.Context, family, version string) (bool, error) {
	f.canaries++
	return !f.unknownRelease, f.canaryErr
}

func newScanner(t *testing.T) (*Scanner, *fakeEngine, *store.Store, *time.Time) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	eng := &fakeEngine{
		db:  DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)},
		out: []store.Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}},
	}
	st.SetClock(func() time.Time { return clock })
	sc := &Scanner{Engine: eng, Store: st, Interval: 6 * time.Hour,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}
	return sc, eng, st, &clock
}

func host(name string, os inventory.OS, ver string) store.HostSnapshot {
	return store.HostSnapshot{Name: name, ZabbixID: name, OS: os,
		Packages: []inventory.Package{{Name: "bash", Version: ver, Arch: "amd64", SourceName: "bash", SourceVersion: ver}}}
}

func TestScannerRescanRules(t *testing.T) {
	sc, eng, st, clock := newScanner(t)
	ctx := context.Background()
	d12 := inventory.OS{ID: "debian", Version: "12"}
	snap := []store.HostSnapshot{
		host("a", d12, "5"),
		host("odd", inventory.OS{Pretty: "Alpine"}, "5"), // unsupported
		{Name: "empty", ZabbixID: "e", OS: d12},          // no packages yet
	}
	if err := st.ReplaceSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if eng.n != 1 {
		t.Fatalf("first run scanned %d hosts", eng.n)
	}
	if _, total, _ := st.ListFindings(ctx, "a", "", 10); total != 1 {
		t.Fatal("no findings stored")
	}
	if s, ok, _ := st.GetScanState(ctx, "odd"); !ok || s.OK || s.Error == "" {
		t.Errorf("unsupported host state: %+v", s)
	}
	// Nothing changed: no rescan.
	*clock = clock.Add(time.Hour)
	sc.Once(ctx)
	if eng.n != 1 {
		t.Fatalf("rescanned unchanged host (%d)", eng.n)
	}
	// Package set changed.
	snap[0] = host("a", d12, "6")
	_ = st.ReplaceSnapshot(ctx, snap)
	sc.Once(ctx)
	if eng.n != 2 {
		t.Fatalf("package change not rescanned (%d)", eng.n)
	}
	// DB changed.
	eng.db.UpdatedAt = eng.db.UpdatedAt.Add(time.Minute)
	sc.Once(ctx)
	if eng.n != 3 {
		t.Fatalf("DB change not rescanned (%d)", eng.n)
	}
	// Interval elapsed.
	*clock = clock.Add(7 * time.Hour)
	sc.Once(ctx)
	if eng.n != 4 {
		t.Fatalf("interval not honoured (%d)", eng.n)
	}
	// DB missing: nothing happens.
	eng.db = DBStatus{}
	*clock = clock.Add(24 * time.Hour)
	sc.Once(ctx)
	if eng.n != 4 {
		t.Fatalf("scanned without DB (%d)", eng.n)
	}
}

func TestScannerFailureIsolated(t *testing.T) {
	sc, eng, st, clock := newScanner(t)
	ctx := context.Background()
	d12 := inventory.OS{ID: "debian", Version: "12"}
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("a", d12, "5"), host("b", d12, "6")})
	sc.Once(ctx)
	if eng.n != 2 {
		t.Fatal("both hosts must be scanned")
	}
	eng.fail = true
	eng.db.UpdatedAt = eng.db.UpdatedAt.Add(time.Minute)
	sc.Once(ctx)
	if eng.n != 4 {
		t.Fatalf("failure of one host stopped the other (%d)", eng.n)
	}
	s, _, _ := st.GetScanState(ctx, "a")
	if s.OK || s.Error == "" {
		t.Errorf("failure not recorded: %+v", s)
	}
	if _, total, _ := st.ListFindings(ctx, "a", "", 10); total != 1 {
		t.Error("last good findings lost after failed scan")
	}
	// Retry only after the back-off.
	sc.Once(ctx)
	if eng.n != 4 {
		t.Fatal("retried immediately")
	}
	*clock = clock.Add(retryAfter + time.Second)
	eng.fail = false
	sc.Once(ctx)
	if eng.n != 6 {
		t.Fatalf("no retry after back-off (%d)", eng.n)
	}
	if s, _, _ := st.GetScanState(ctx, "a"); !s.OK {
		t.Error("state not recovered")
	}
}

// A host without OS data (agent off, items missing) is skipped without an
// engine call and an ERROR log, but stays recorded as not scanned.
func TestScannerNoOSDataSkipped(t *testing.T) {
	sc, eng, st, _ := newScanner(t)
	ctx := context.Background()
	var logs strings.Builder
	sc.Log = slog.New(slog.NewTextHandler(&logs, nil))
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("off", inventory.OS{}, "5")})
	sc.Once(ctx)
	if eng.n != 0 {
		t.Fatalf("engine called for a host without OS data (%d)", eng.n)
	}
	s, _, _ := st.GetScanState(ctx, "off")
	if s.OK || !strings.Contains(s.Error, "no OS data") {
		t.Errorf("not recorded as not scanned: %+v", s)
	}
	if strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("logged as error: %s", logs.String())
	}
}

// A host that reports an OS PatchSight has no advisory data for is not sent to the engine. Its scan
// state says "OS not supported", never ok, never clean.
func TestScannerUnsupportedOSSkipped(t *testing.T) {
	for _, pretty := range []string{"Gentoo Linux", "openSUSE Tumbleweed", "Amazon Linux 2023", "FreeBSD 14.1-RELEASE", "Alpine Linux edge"} {
		sc, eng, st, _ := newScanner(t)
		ctx := context.Background()
		var logs strings.Builder
		sc.Log = slog.New(slog.NewTextHandler(&logs, nil))
		_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("odd", inventory.OSFromPretty(pretty), "5")})
		sc.Once(ctx)
		if eng.n != 0 {
			t.Fatalf("%s: engine called for an unsupported OS (%d)", pretty, eng.n)
		}
		s, _, _ := st.GetScanState(ctx, "odd")
		if s.OK || !strings.Contains(s.Error, "OS not supported ("+pretty+")") || !strings.Contains(s.Error, "not clean") {
			t.Errorf("%s: not recorded as not covered: %+v", pretty, s)
		}
		if strings.Contains(logs.String(), "level=ERROR") {
			t.Errorf("%s: logged as error: %s", pretty, logs.String())
		}
	}
}

// An Alpine host is built into an apk SBOM like an Alpine image: pkg:apk purls with the origin as the source.
func TestAlpineHostSBOM(t *testing.T) {
	os_ := inventory.OSFromPretty("Alpine Linux v3.21")
	pkgs := []inventory.Package{{Name: "libcrypto3", Version: "3.3.2-r1", Arch: "x86_64", SourceName: "openssl", SourceVersion: "3.3.2-r1"}}
	b, err := BuildSBOM(os_, pkgs, nil)
	if err != nil || !strings.Contains(string(b), "pkg:apk/alpine/libcrypto3@3.3.2-r1?arch=x86_64\\u0026distro=3.21") && !strings.Contains(string(b), "pkg:apk/alpine/libcrypto3@3.3.2-r1?arch=x86_64&distro=3.21") {
		t.Fatalf("%v %s", err, b)
	}
	if _, err := BuildSBOM(inventory.OSFromPretty("Alpine Linux edge"), pkgs, nil); err != ErrUnsupportedOS {
		t.Errorf("Alpine edge: %v", err)
	}
}

// logLevels records "LEVEL message" of each log record.
type logLevels struct {
	slog.Handler
	rows *[]string
}

func (h logLevels) Handle(_ context.Context, r slog.Record) error {
	*h.rows = append(*h.rows, r.Level.String()+" "+r.Message)
	return nil
}

// A host that stays without OS data warns once; later passes log at debug level; when it delivers OS
// data again and loses it later, it warns again.
func TestScannerSkipWarnsOnce(t *testing.T) {
	sc, _, st, _ := newScanner(t)
	ctx := context.Background()
	rows := &[]string{}
	sc.Log = slog.New(logLevels{slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}), rows})
	const skip = "vulnerability scan skipped: host reports no OS data"
	take := func() []string { r := *rows; *rows = nil; return r }
	has := func(rs []string, want string) bool { return slices.Contains(rs, want) }
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("off", inventory.OS{}, "5")})
	sc.Once(ctx)
	if r := take(); !has(r, "WARN "+skip) {
		t.Fatalf("first pass: %q", r)
	}
	sc.Once(ctx)
	if r := take(); has(r, "WARN "+skip) || !has(r, "DEBUG "+skip) {
		t.Fatalf("second pass must log at debug: %q", r)
	}
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("off", inventory.OS{ID: "debian", Version: "12"}, "5")})
	sc.Once(ctx)
	if r := take(); has(r, "WARN "+skip) || !has(r, "INFO "+skip+": recovered") {
		t.Fatalf("recovery pass: %q", r)
	}
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("off", inventory.OS{}, "5")})
	sc.Once(ctx)
	if r := take(); !has(r, "WARN "+skip) {
		t.Fatalf("after recovery: %q", r)
	}
}
