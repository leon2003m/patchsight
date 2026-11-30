package vuln

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func parseFixture(t *testing.T, name string, rePkgImage bool) Report {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	re := rePkgName
	if rePkgImage {
		re = reImagePkg
	}
	rep, err := parseReport(raw, re)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// The fixtures are trimmed real Trivy 0.76.2 reports (see lab/scripts/trivy-limits.sh).
func TestParseReportFacts(t *testing.T) {
	// debian 10 SBOM: findings AND the EOSL flag.
	if r := parseFixture(t, "trivy-debian10-eosl.json", false); !r.EOSL || len(r.Findings) != 2 || r.OSFamily != "debian" || r.OSName != "10" || r.Sections != 1 {
		t.Errorf("debian 10: %+v", r)
	}
	// debian 15: a release the DB does not know. Nothing in the report says so.
	if r := parseFixture(t, "trivy-debian15-unknown.json", false); r.EOSL || len(r.Findings) != 0 || r.OSFamily != "debian" || r.Sections != 1 {
		t.Errorf("debian 15: %+v", r)
	}
	// alpine 3.12 image: EOSL.
	if r := parseFixture(t, "trivy-image-alpine312-eosl.json", true); !r.EOSL || r.OSFamily != "alpine" || len(r.Findings) != 3 {
		t.Errorf("alpine image: %+v", r)
	}
	// busybox image: no OS, no result section at all.
	if r := parseFixture(t, "trivy-image-busybox.json", true); r.OSFamily != "" || r.Sections != 0 || r.EOSL || len(r.Findings) != 0 {
		t.Errorf("busybox image: %+v", r)
	}
}

func scanOnce(t *testing.T, eng *fakeEngine, os inventory.OS) store.HostStatus {
	t.Helper()
	sc, _, st, _ := newScanner(t)
	sc.Engine = eng
	ctx := context.Background()
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("a", os, "5")}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	hs, err := st.HostStatus(ctx)
	if err != nil || len(hs) != 1 {
		t.Fatalf("%v %v", hs, err)
	}
	return hs[0]
}

func newFake() *fakeEngine {
	return &fakeEngine{db: DBStatus{Present: true, UpdatedAt: time.Now().Add(-time.Hour)},
		out: []store.Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}}
}

var d12 = inventory.OS{ID: "debian", Version: "12"}

func TestHostScanLimits(t *testing.T) {
	// healthy: findings from a known release, no limit, no canary needed.
	eng := newFake()
	h := scanOnce(t, eng, d12)
	if len(h.ScanLimits) != 0 || eng.canaries != 0 || h.ScanState != store.ScanOK || h.Findings == nil || h.Findings.High != 1 {
		t.Errorf("healthy: %+v canaries=%d", h, eng.canaries)
	}

	// 1: end of life, findings kept.
	eng = newFake()
	eng.eosl = true
	h = scanOnce(t, eng, inventory.OS{ID: "debian", Version: "10"})
	if !slices.Equal(h.ScanLimits, []string{store.LimitOSEOL}) || h.CoverageState != store.StateUnknown || h.Findings == nil || h.Findings.High != 1 {
		t.Errorf("eol: %+v", h)
	}

	// 2: zero findings and the canary finds no data for the release.
	eng = newFake()
	eng.out, eng.unknownRelease = nil, true
	h = scanOnce(t, eng, inventory.OS{ID: "debian", Version: "15"})
	if !slices.Equal(h.ScanLimits, []string{store.LimitOSUnknown}) || h.CoverageState != store.StateUnknown || h.ScanState != store.ScanOK {
		t.Errorf("unknown release: %+v", h)
	}
	// ... but zero findings on a known release is a real zero.
	eng = newFake()
	eng.out = nil
	h = scanOnce(t, eng, d12)
	if len(h.ScanLimits) != 0 || eng.canaries != 1 || h.Findings == nil || *h.Findings != (store.Severities{}) {
		t.Errorf("known release, no findings: %+v canaries=%d", h, eng.canaries)
	}
	// A failing canary fails the scan: never recorded as a clean ok.
	eng = newFake()
	eng.out, eng.canaryErr = nil, errors.New("canary failed")
	h = scanOnce(t, eng, d12)
	if h.ScanState != store.ScanFailed {
		t.Errorf("canary error: %+v", h)
	}

	// 4: entries dropped by validation; the valid ones stay.
	eng = newFake()
	eng.rejected = 2
	h = scanOnce(t, eng, d12)
	if !slices.Equal(h.ScanLimits, []string{store.LimitFindingsRejected}) || h.CoverageState != store.StateUnknown || h.Findings.High != 1 {
		t.Errorf("rejected: %+v", h)
	}
	// several at once
	eng = newFake()
	eng.eosl, eng.rejected = true, 1
	h = scanOnce(t, eng, d12)
	if !slices.Equal(h.ScanLimits, []string{store.LimitOSEOL, store.LimitFindingsRejected}) {
		t.Errorf("both: %+v", h.ScanLimits)
	}
}

// The limits are those of the newest successful scan: a later clean scan clears them.
func TestHostScanLimitsClear(t *testing.T) {
	sc, eng, st, clock := newScanner(t)
	ctx := context.Background()
	eng.eosl = true
	_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{host("a", d12, "5")})
	sc.Once(ctx)
	if hs, _ := st.HostStatus(ctx); len(hs[0].ScanLimits) != 1 {
		t.Fatalf("%+v", hs[0])
	}
	eng.eosl = false
	*clock = clock.Add(7 * time.Hour)
	sc.Once(ctx)
	if hs, _ := st.HostStatus(ctx); len(hs[0].ScanLimits) != 0 {
		t.Errorf("limits not cleared: %+v", hs[0])
	}
}

// ---- release canary against a fake trivy ----

// canaryTrivy answers with findings only for Debian 12 SBOMs and counts its runs.
func canaryTrivy(t *testing.T) (*Trivy, string) {
	t.Helper()
	dir := t.TempDir()
	counter := filepath.Join(dir, "runs")
	fix, _ := filepath.Abs("testdata/trivy-debian10-eosl.json")
	bin := fakeTrivy(t, `for f; do :; done
echo run >> `+counter+`
if grep -q '"name":"debian","version":"12"' "$f" || grep -q '"name":"ubuntu","version":"24.04"' "$f"; then cat `+fix+`; else echo '{"Results":null}'; fi`)
	cache := filepath.Join(dir, "cache")
	if err := os.MkdirAll(filepath.Join(cache, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeDB(t, cache, "2026-11-07T12:00:00Z")
	return &Trivy{Binary: bin, CacheDir: cache, Timeout: 10 * time.Second}, counter
}

func writeDB(t *testing.T, cache, updated string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(cache, "db", "trivy.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "db", "metadata.json"), []byte(`{"UpdatedAt":"`+updated+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runs(t *testing.T, counter string) int {
	b, _ := os.ReadFile(counter)
	return strings.Count(string(b), "run")
}

func TestReleaseKnownCanary(t *testing.T) {
	tr, counter := canaryTrivy(t)
	ctx := context.Background()
	ask := func(family, ver string) bool {
		t.Helper()
		k, err := tr.ReleaseKnown(ctx, family, ver)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if !ask("debian", "12") || runs(t, counter) != 1 {
		t.Fatalf("debian 12 must be known after one run, runs=%d", runs(t, counter))
	}
	if !ask("debian", "12") || !ask("debian", "12.5") || runs(t, counter) != 1 {
		t.Errorf("answer not cached (a point release maps to its major): runs=%d", runs(t, counter))
	}
	if !ask("ubuntu", "24.04") {
		t.Error("ubuntu 24.04 unknown")
	}
	before := runs(t, counter)
	if ask("debian", "15") || runs(t, counter)-before != len(canarySources) {
		t.Errorf("debian 15 must be unknown after trying every canary source: %d runs", runs(t, counter)-before)
	}
	if ask("ubuntu", "27.10") {
		t.Error("ubuntu 27.10 known")
	}
	// Version strings the DB cannot know are refused without running trivy.
	before = runs(t, counter)
	if ask("debian", "trixie/sid") || ask("ubuntu", "../../x") || ask("debian", "") || runs(t, counter) != before {
		t.Error("odd version strings must be unknown without a scan")
	}
	// A family without a canary counts as unknown, without a scan.
	if ask("alpine", "3.12.0") || runs(t, counter) != before {
		t.Error("alpine")
	}
	// A new DB version drops the cache.
	before = runs(t, counter)
	writeDB(t, tr.CacheDir, "2026-11-08T12:00:00Z")
	if !ask("debian", "12") || runs(t, counter) != before+1 {
		t.Errorf("DB change did not refresh the canary: %d", runs(t, counter)-before)
	}
	// A scan error is an error, not "unknown", and is not cached.
	tr.Binary = fakeTrivy(t, `echo boom >&2; exit 1`)
	if _, err := tr.ReleaseKnown(ctx, "debian", "13"); err == nil {
		t.Error("trivy failure hidden")
	}
}

// ---- images ----

func imageHost(t *testing.T, eng *fakeImages) (*store.Store, *ImageScanner) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var cs []inventory.Container
	for _, c := range "abcde" {
		d := digest(byte(c))
		cs = append(cs, inventory.Container{Name: "c-" + string(c), ImageRef: "registry:5000/" + string(c) + ":1", ImageDigest: d, State: "running",
			ScanRef: "registry:5000/" + string(c) + "@" + d})
	}
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "h", ZabbixID: "1", ContainersKnown: true, Containers: cs}}); err != nil {
		t.Fatal(err)
	}
	return st, &ImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func TestImageLimits(t *testing.T) {
	eosl := parseFixture(t, "trivy-image-alpine312-eosl.json", true)
	busybox := parseFixture(t, "trivy-image-busybox.json", true)
	deb := func(os, name string, fs ...store.Finding) Report {
		return Report{Findings: fs, OSFamily: os, OSName: name, Sections: 1}
	}
	fnd := store.Finding{Pkg: "musl", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Now()}, reports: map[string]Report{
		"registry:5000/a@" + digest('a'): eosl,    // end of life: findings and the reason
		"registry:5000/b@" + digest('b'): busybox, // no OS, no sections
		// scratch image with a Go binary: no OS, but a result section: covered
		"registry:5000/c@" + digest('c'): {Findings: []store.Finding{fnd}, Sections: 1},
		"registry:5000/d@" + digest('d'): {Findings: []store.Finding{fnd}, Rejected: 2, OSFamily: "debian", OSName: "12.5", Sections: 1}, // dropped entries
		"registry:5000/e@" + digest('e'): deb("debian", "15"),                                                                            // release the DB does not know
	}, unknownRelease: true}
	st, sc := imageHost(t, eng)
	ctx := context.Background()
	sc.Once(ctx)
	d, _, err := st.GetHost(ctx, "h")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		scan   string
		limits []string
		total  int
	}{
		"c-a": {store.ImageLimited, []string{store.LimitOSEOL}, 3},
		"c-b": {store.ImageLimited, []string{store.LimitNoOS}, 0},
		"c-c": {store.ImageScanned, nil, 1},
		"c-d": {store.ImageLimited, []string{store.LimitFindingsRejected}, 1},
		"c-e": {store.ImageLimited, []string{store.LimitOSUnknown}, 0},
	}
	for _, v := range d.ContainerViews {
		w := want[v.Name]
		if v.Scan != w.scan || !slices.Equal(v.Limits, w.limits) || v.Total != w.total {
			t.Errorf("%s: scan=%s limits=%v total=%d, want %+v", v.Name, v.Scan, v.Limits, v.Total, w)
		}
		if w.limits != nil && v.Reason == "" {
			t.Errorf("%s: no reason shown", v.Name)
		}
	}
	if d.ContainersNotScanned != 4 {
		t.Errorf("ContainersNotScanned = %d, want 4 (limited images are not covered)", d.ContainersNotScanned)
	}
	// Their findings still count for the host in the status API.
	hs, _ := st.HostStatus(ctx)
	if hs[0].ContainersNotScanned != 4 || hs[0].Findings != nil {
		t.Errorf("status: %+v", hs[0])
	}
}

// A limited image whose scan is repeated with a clean result becomes covered again.
func TestImageLimitClears(t *testing.T) {
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Now()}, reports: map[string]Report{
		"registry:5000/a@" + digest('a'): {OSFamily: "alpine", OSName: "3.12.0", EOSL: true, Sections: 1}}}
	st, sc := imageHost(t, eng)
	ctx := context.Background()
	sc.Once(ctx)
	if h, _, _ := st.GetHost(ctx, "h"); h.ContainersNotScanned == 0 {
		t.Fatal("not limited")
	}
	eng.reports["registry:5000/a@"+digest('a')] = Report{OSFamily: "alpine", OSName: "3.20.0", Sections: 1}
	eng.db.UpdatedAt = eng.db.UpdatedAt.Add(time.Hour)
	sc.Once(ctx)
	for _, v := range func() []store.ContainerView { d, _, _ := st.GetHost(ctx, "h"); return d.ContainerViews }() {
		if v.Name == "c-a" && (v.Scan != store.ImageScanned || len(v.Limits) != 0) {
			t.Errorf("limit stayed: %+v", v)
		}
	}
}

// An image of a family without a canary and without any OS finding is asked
// like Debian and Ubuntu; the engine answers unknown, so it is not covered.
func TestImageOtherFamilyWithoutOSFindingIsLimited(t *testing.T) {
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Now()}, unknownRelease: true, reports: map[string]Report{
		"registry:5000/a@" + digest('a'): {OSFamily: "alpine", OSName: "3.99.0", Sections: 1}}}
	st, sc := imageHost(t, eng)
	ctx := context.Background()
	sc.Once(ctx)
	d, _, _ := st.GetHost(ctx, "h")
	for _, v := range d.ContainerViews {
		if v.Name == "c-a" && !slices.Contains(v.Limits, store.LimitOSUnknown) {
			t.Errorf("alpine image with unknown release covered: %+v", v)
		}
	}
	if d.ContainersNotScanned == 0 {
		t.Error("host does not count the limited image")
	}
}
