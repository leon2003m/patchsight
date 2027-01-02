package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// hdrWorld: three hosts of tenant a (two builds of a kernel, one not booted), tenant b and no tenant.
type hdrWorld struct {
	s      *Store
	clock  *time.Time
	reboot map[string]bool
	tenant map[string]string
}

func (w *hdrWorld) snaps() []HostSnapshot {
	var out []HostSnapshot
	for _, n := range []string{"ha", "hb", "hc", "hd"} {
		rb := w.reboot[n]
		h := HostSnapshot{Name: n, ZabbixID: n, TenantID: w.tenant[n], RebootRequired: &rb}
		h.Packages = []inventory.Package{
			{Name: "openssl", Version: "3.0.1", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.1"},
			{Name: "bash", Version: "5.0", Arch: "amd64", SourceName: "bash", SourceVersion: "5.0"},
			{Name: "linux-image-6.1.0-18-amd64", Version: "6.1.76-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.76-1"},
			{Name: "linux-image-6.1.0-21-amd64", Version: "6.1.90-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.90-1"},
		}
		out = append(out, h)
	}
	return out
}

func newHdrWorld(t *testing.T) *hdrWorld {
	t.Helper()
	s := open(t)
	clock := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return clock })
	s.SetParkDays(30)
	w := &hdrWorld{s: s, clock: &clock, reboot: map[string]bool{}, tenant: map[string]string{"ha": "a", "hb": "a", "hc": "b", "hd": ""}}
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, w.snaps()); err != nil {
		t.Fatal(err)
	}
	for i, n := range []string{"ha", "hb", "hc", "hd"} {
		fs := []Finding{
			df("CVE-1", "openssl", "openssl", "3.0.1", "3.0.9"),
			df("CVE-2", "bash", "bash", "5.0", "5.1"),
			df("CVE-3", "bash", "bash", "5.0", ""),
			soonF(df("CVE-4", "openssl", "openssl", "3.0.1", "3.0.2")),
			df("CVE-5", "linux-image-6.1.0-18-amd64", "linux", "6.1.76-1", "6.1.90-1"),
		}
		if i%2 == 0 {
			fs = append(fs, df("CVE-6", "openssl", "openssl", "3.0.1", "3.0.8"))
		}
		if err := s.SaveScan(ctx, n, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// hdrPages are the requests that the header answers.
var hdrPages = []struct {
	name string
	sp   CVESpec
}{
	{"vulns", CVESpec{Limit: 25}},
	{"findings", CVESpec{}},
	{"vulns sorted", CVESpec{Sort: "hosts", Desc: true, Offset: 1, Limit: 3}},
	{"vulns by id", CVESpec{Sort: "id", Limit: 2}},
	{"fix", CVESpec{Limit: 1, HeaderOnly: true}},
	{"fix page", CVESpec{Limit: 1, HeaderOnly: true, Funnel: FunnelPages{Updates: FunnelPage{Limit: 2}, Images: FunnelPage{Limit: 2}}}},
	{"fix sorted", CVESpec{Limit: 1, HeaderOnly: true, Funnel: FunnelPages{Updates: FunnelPage{Sort: "host", Desc: true, Offset: 1, Limit: 2}}}},
	{"fix by cves", CVESpec{Limit: 1, HeaderOnly: true, Funnel: FunnelPages{Updates: FunnelPage{Sort: "cves", Limit: 3}}}},
}

// headerOf is what the header decides, as JSON (HeaderOnly leaves the page counts out).
func headerOf(gl CVEGroupList, only bool) string {
	type h struct {
		ActNow            ActNowCounts
		CVEs              int
		Funnel            Funnel
		KEVData, EPSSData bool
		Groups            []CVEGroup
		Combined          *CombinedList `json:",omitempty"`
	}
	x := h{ActNow: gl.ActNow, CVEs: gl.CVEs, Funnel: gl.Funnel, KEVData: gl.KEVData, EPSSData: gl.EPSSData, Groups: gl.Groups}
	if !only {
		x.Combined = &gl.Combined
	} else {
		x.Groups = nil // the To fix page reads none
	}
	b, _ := json.Marshal(x)
	return string(b)
}

// checkHdr compares the pages of the stored header with the computation, for every scope. The pages are read
// first with the row of the last build, which may be stale (then the computation answers).
func checkHdr(t *testing.T, s *Store, step string, wantFresh map[string]bool) {
	t.Helper()
	ctx := context.Background()
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b")} {
		_, names, _ := hdrScope(sc)
		name := fmt.Sprint(names)
		if want, ok := wantFresh[name]; ok && s.HeaderStoreFresh(ctx, sc) != want {
			t.Fatalf("%s: scope %s fresh=%v, want %v", step, name, !want, want)
		}
		for _, pg := range hdrPages {
			useHeaderStore = false
			slow, err := s.ListCVEPage(ctx, sc, CombinedFilter{Park: true}, pg.sp)
			useHeaderStore = true
			if err != nil {
				t.Fatal(err)
			}
			for run := 0; run < 3; run++ { // the second and third read the kept exception pass and overlay
				got, err := s.ListCVEPage(ctx, sc, CombinedFilter{Park: true}, pg.sp)
				if err != nil {
					t.Fatal(err)
				}
				if a, b := headerOf(got, pg.sp.HeaderOnly), headerOf(slow, pg.sp.HeaderOnly); a != b {
					t.Fatalf("%s: scope %s, page %s, run %d differs\n stored: %s\n slow:   %s", step, name, pg.name, run, a, b)
				}
			}
		}
		// the findings view
		useHeaderStore = false
		sgl, sl, err := s.ListFindingsPage(ctx, sc, CombinedFilter{Park: true}, 0, 5)
		useHeaderStore = true
		if err != nil {
			t.Fatal(err)
		}
		gl, l, err := s.ListFindingsPage(ctx, sc, CombinedFilter{Park: true}, 0, 5)
		if err != nil {
			t.Fatal(err)
		}
		if a, b := headerOf(gl, false), headerOf(sgl, false); a != b {
			t.Fatalf("%s: scope %s, findings view header differs\n stored: %s\n slow:   %s", step, name, a, b)
		}
		la, _ := json.Marshal(l)
		lb, _ := json.Marshal(sl)
		if string(la) != string(lb) {
			t.Fatalf("%s: scope %s, findings view rows differ", step, name)
		}
	}
}

func buildAll(t *testing.T, s *Store) {
	t.Helper()
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b")} {
		if err := s.BuildHeader(context.Background(), sc); err != nil {
			t.Fatal(err)
		}
	}
}

// TestHeaderStoreEqualsSlowPath: the stored header gives the numbers of the computation for all hosts, the
// tenants and two tenants, and a write marks only the rows of the tenants it touches.
func TestHeaderStoreEqualsSlowPath(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	w := newHdrWorld(t)
	s := w.s
	ctx := context.Background()
	if s.HeaderStoreFresh(ctx, AllScope) {
		t.Fatal("a row before a build")
	}
	checkHdr(t, s, "no row", nil)
	buildAll(t, s)
	all, a, b, ab := "[*]", "[a]", "[b]", "[a b]"
	checkHdr(t, s, "built", map[string]bool{all: true, a: true, b: true, ab: true})

	// an assessment on a host of tenant a: the rows of a, a+b and all are stale; the row of b is not
	if _, err := s.AssessScoped(ctx, AllScope, "u", AssessInput{Host: "ha", VulnID: "CVE-1", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	checkHdr(t, s, "assessment", map[string]bool{all: false, a: false, b: true, ab: false})
	buildAll(t, s)
	checkHdr(t, s, "assessment, built", map[string]bool{all: true, a: true, b: true, ab: true})

	// a scan of a host of tenant b
	if err := s.SaveScan(ctx, "hc", "h2", "db", []Finding{df("CVE-1", "openssl", "openssl", "3.0.1", "3.0.9"), df("CVE-7", "bash", "bash", "5.0", "5.2")}); err != nil {
		t.Fatal(err)
	}
	checkHdr(t, s, "scan of b", map[string]bool{all: false, a: true, b: false, ab: false})
	buildAll(t, s)
	checkHdr(t, s, "scan of b, built", map[string]bool{all: true, a: true, b: true, ab: true})

	// a kernel that now needs a reboot (inventory snapshot)
	w.reboot["hb"] = true
	if err := s.ReplaceSnapshot(ctx, w.snaps()); err != nil {
		t.Fatal(err)
	}
	checkHdr(t, s, "reboot flag", map[string]bool{all: false, a: false})
	buildAll(t, s)
	checkHdr(t, s, "reboot flag, built", map[string]bool{all: true, a: true, b: true, ab: true})

	// the KEV feed
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-4", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	checkHdr(t, s, "KEV", map[string]bool{all: false, a: false, b: false, ab: false})
	buildAll(t, s)
	checkHdr(t, s, "KEV, built", map[string]bool{all: true, a: true, b: true, ab: true})

	// a host moves to another tenant
	w.tenant["hc"] = "a"
	if err := s.ReplaceSnapshot(ctx, w.snaps()); err != nil {
		t.Fatal(err)
	}
	checkHdr(t, s, "tenant move", map[string]bool{all: false, a: false, b: false, ab: false})
	buildAll(t, s)
	checkHdr(t, s, "tenant move, built", map[string]bool{all: true, a: true, b: true, ab: true})

	// a host is gone
	delete(w.tenant, "hd")
	snaps := w.snaps()
	if err := s.ReplaceSnapshot(ctx, snaps[:3]); err != nil {
		t.Fatal(err)
	}
	checkHdr(t, s, "host gone", map[string]bool{all: false})
	buildAll(t, s)
	checkHdr(t, s, "host gone, built", map[string]bool{all: true, a: true, b: true, ab: true})

	// an assessment that expires: the row is not used after its time
	if _, err := s.AssessScoped(ctx, AllScope, "u", AssessInput{Host: "hb", VulnID: "CVE-2", State: AssessNotAffected, Justification: "component_not_present", Note: "n", ExpiryDays: 2}); err != nil {
		t.Fatal(err)
	}
	buildAll(t, s)
	checkHdr(t, s, "expiry set", map[string]bool{all: true, a: true})
	*w.clock = w.clock.Add(72 * time.Hour)
	checkHdr(t, s, "after expiry", map[string]bool{all: false, a: false, b: true})
}

// TestHeaderStoreRaceWritesNothing: a write between the start of a build and its end leaves no row.
func TestHeaderStoreRaceWritesNothing(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	w := newHdrWorld(t)
	s := w.s
	ctx := context.Background()
	_, names, _ := hdrScope(AllScope)
	fp, err := s.hdrFP(ctx, names)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "ha", "h3", "db", []Finding{df("CVE-9", "bash", "bash", "5.0", "5.2")}); err != nil {
		t.Fatal(err)
	}
	if err := s.writeHeader(ctx, "*", names, fp, time.Now().Add(time.Hour), `{}`, s.rollupSig()); err != nil {
		t.Fatal(err)
	}
	if s.HeaderStoreFresh(ctx, AllScope) {
		t.Fatal("a row was written from a state that is gone")
	}
}

// TestHeaderStoreOnlyDefaultView: a filter takes the computation.
func TestHeaderStoreOnlyDefaultView(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	w := newHdrWorld(t)
	buildAll(t, w.s)
	for _, f := range []CombinedFilter{
		{Park: true, FindingFilter: FindingFilter{Severity: "HIGH"}},
		{Park: true, FindingFilter: FindingFilter{Host: "ha"}},
		{Park: true, Location: LocHost},
		{Park: true, Fix: FixAvailable},
		{Park: true, Priority: TierNow},
		{Park: true, FindingFilter: FindingFilter{Hosts: []string{"ha"}}},
		{},
	} {
		if hdrDefault(f) {
			t.Errorf("%+v is not the default view", f)
		}
	}
	if !hdrDefault(CombinedFilter{Park: true, Sort: "id", Desc: true}) {
		t.Error("a sort changes no number of the header")
	}
}

// TestHeaderStoreNotForKEVTab: the KEV tab of /fix counts the KEV CVEs only, so a fresh stored header (which counts
// every CVE) must not answer it.
func TestHeaderStoreNotForKEVTab(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	w := newHdrWorld(t)
	ctx := context.Background()
	f := CombinedFilter{Park: true}
	before, err := w.s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 100, KEVOnly: true, Lean: true})
	if err != nil {
		t.Fatal(err)
	}
	buildAll(t, w.s)
	if !w.s.HeaderStoreFresh(ctx, AllScope) {
		t.Fatal("no fresh row after the build")
	}
	after, err := w.s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 100, KEVOnly: true, Lean: true})
	if err != nil {
		t.Fatal(err)
	}
	if after.CVEs != before.CVEs || len(after.Groups) != len(before.Groups) {
		t.Fatalf("KEV tab with a stored header: %d CVEs / %d rows, without: %d / %d", after.CVEs, len(after.Groups), before.CVEs, len(before.Groups))
	}
	for _, g := range after.Groups {
		if !g.KEV {
			t.Fatalf("%s on the KEV tab is not on KEV", g.VulnID)
		}
	}
}
