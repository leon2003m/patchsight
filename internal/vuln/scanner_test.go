package vuln

import (
	"context"
	"errors"
	"io"
	"log/slog"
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
