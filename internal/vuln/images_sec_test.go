package vuln

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func secStore(t *testing.T, clock *time.Time) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetClock(func() time.Time { return *clock })
	return st
}

func hostWith(name, repo string, c byte) store.HostSnapshot {
	return store.HostSnapshot{Name: name, ZabbixID: name, ContainersKnown: true, Containers: []inventory.Container{
		{Name: "c", ImageRef: repo + ":1", ImageDigest: digest(c), State: "running", ScanRef: repo + "@" + digest(c)}}}
}

func secScanner(st *store.Store, eng *fakeImages, clock *time.Time) *ImageScanner {
	return &ImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return *clock }}
}

// Two hosts name different repositories for one digest: an OCI VEX statement
// (bound to a repository chosen by a host) must not be stored.
func TestImageVEXDroppedForMultiRepoDigest(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("h1", "registry:5000/real", 'a'), hostWith("h2", "registry:5000/evil", 'a'), hostWith("h3", "registry:5000/solo", 'b')}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)},
		out: []store.Finding{{Pkg: "musl", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", VexStatus: "not_affected"}}}
	secScanner(st, eng, &clock).Once(ctx)
	if has, _ := st.ImageHasVEX(ctx, digest('a')); has {
		t.Error("multi-repository digest kept a VEX status")
	}
	if has, _ := st.ImageHasVEX(ctx, digest('b')); !has {
		t.Error("single-repository digest lost its VEX status")
	}
}

// A digest scanned (with VEX) while one host used it is rescanned without VEX once
// a second host names another repository for it.
func TestImageVEXDroppedWhenSecondRepoAppears(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("h1", "registry:5000/real", 'a')}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)},
		out: []store.Finding{{Pkg: "musl", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", VexStatus: "not_affected"}}}
	sc := secScanner(st, eng, &clock)
	sc.Once(ctx)
	if has, _ := st.ImageHasVEX(ctx, digest('a')); !has {
		t.Fatal("VEX expected for the single repository")
	}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("h1", "registry:5000/real", 'a'), hostWith("h2", "registry:5000/evil", 'a')}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if has, _ := st.ImageHasVEX(ctx, digest('a')); has {
		t.Error("VEX status survived a second repository")
	}
}

// A host's bad reference must not blank the good result of the digest: the other
// references are tried, and a failure never replaces a good row of another ref.
func TestImageFailureOfOneRefKeepsGoodResult(t *testing.T) {
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st := secStore(t, &clock)
	ctx := context.Background()
	bad, good := "registry:5000/aaa-nope@"+digest('a'), "registry:5000/real@"+digest('a')
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{hostWith("h1", "registry:5000/real", 'a'), hostWith("h2", "registry:5000/aaa-nope", 'a')}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)}, fail: map[string]bool{bad: true},
		out: []store.Finding{{Pkg: "musl", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}}
	secScanner(st, eng, &clock).Once(ctx)
	check := func(when string) {
		d, _, _ := st.GetHost(ctx, "h1")
		for _, v := range d.ContainerViews {
			if v.Scan != store.ImageScanned || v.Total != 1 {
				t.Errorf("%s: %+v", when, v)
			}
		}
	}
	check("fallback ref")
	// Direct failure record of the other reference leaves the good row alone.
	if err := st.SaveImageScanFailure(ctx, digest('a'), bad, "manifest unknown"); err != nil {
		t.Fatal(err)
	}
	check("after failure of another ref")
	// The failure of the stored reference itself is recorded.
	if err := st.SaveImageScanFailure(ctx, digest('a'), good, "boom"); err != nil {
		t.Fatal(err)
	}
	d, _, _ := st.GetHost(ctx, "h1")
	if d.ContainerViews[0].Scan != store.ImageFailed {
		t.Errorf("failure of the stored ref not recorded: %+v", d.ContainerViews[0])
	}
}
