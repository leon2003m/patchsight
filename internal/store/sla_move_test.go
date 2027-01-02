package store

import (
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// A CVE that moves between the scanner finding and the NVD finding of a package stayed open: its SLA
// clock does not restart (docs/HISTORY-DESIGN.md 2.2).
func TestSLAClockKeptAcrossSourceMove(t *testing.T) {
	t.Parallel()
	const scanFixed, nvdFixed = "2", "3"
	for name, c := range map[string]struct {
		scanFix, nvdFix string // fixed version of each source, "" = none known
		nvdSeverity     string
		// inferred: the scanner has no fix, apt offers one.
		inferred bool
	}{
		"both have the fix":               {scanFix: scanFixed, nvdFix: nvdFixed, nvdSeverity: "HIGH"},
		"NVD rates it another tier":       {scanFix: scanFixed, nvdFix: nvdFixed, nvdSeverity: "LOW"},
		"NVD has no fix":                  {scanFix: scanFixed, nvdSeverity: "HIGH"},
		"fix of the scanner is inferred":  {nvdSeverity: "HIGH", inferred: true},
		"NVD has no fix, inferred onward": {nvdSeverity: "LOW", inferred: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := newLifeEnv(t, "a")
			// the inventory is read again after each step, so that the apt candidates stay current
			advance := func(d time.Duration) {
				t.Helper()
				e.advance(d)
				snap := HostSnapshot{Name: "a", ZabbixID: "z-a", PackagesAt: e.clock,
					Packages: []inventory.Package{{Name: "docker-ce", Version: "1"}}}
				if c.inferred {
					snap.Upgradable = []inventory.Upgradable{{Name: "docker-ce", Current: "1", Candidate: "2", OriginSuite: "noble-security"}}
				}
				if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{snap}); err != nil {
					t.Fatal(err)
				}
			}
			advance(0)
			m := ThirdPartyMatch{Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
			if err := e.s.SaveThirdPartyMatches(e.ctx, true, []ThirdPartyMatch{m}); err != nil {
				t.Fatal(err)
			}
			nvd := Finding{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1",
				Severity: c.nvdSeverity, FixedVersion: c.nvdFix, Status: "affected"}
			scan := slaFinding("a", "CVE-1", 0, c.scanFix)
			scan.Pkg, scan.Installed, scan.SourceName, scan.Severity, scan.Status = "docker-ce", "1", "", "HIGH", "affected"
			if c.nvdSeverity == "HIGH" { // the same tier as the finding of the scanner
				nvd.AttackVector, nvd.PrivRequired, nvd.Impact = scan.AttackVector, scan.PrivRequired, scan.Impact
			}
			match := func() {
				t.Helper()
				if err := e.s.SaveThirdPartyFindings(e.ctx, []Finding{nvd}); err != nil {
					t.Fatal(err)
				}
			}
			e.scan("a", true, nil, scan)
			match()
			advance(400 * day)
			e.scan("a", true, nil, scan)
			if o := e.overdue(AllScope); o.Total != 1 {
				t.Fatalf("overdue under the scanner: %+v", o)
			}
			for range 2 {
				advance(day / 24)
				e.scan("a", true, nil) // the scan stops: the NVD finding takes over
				match()
				want := 0 // no fix known, never overdue
				if c.nvdFix != "" {
					want = 1
				}
				if o := e.overdue(AllScope); o.Total != want {
					t.Errorf("under NVD: %d overdue, want %d", o.Total, want)
				}
				advance(day / 24)
				e.scan("a", true, nil, scan)
				match()
				if o := e.overdue(AllScope); o.Total != 1 {
					t.Errorf("back under the scanner: %+v", o)
				}
			}
			e.lifeCheck("end", true)
		})
	}
}

// moveEnv is a host with docker-ce of a third-party repository that NVD by CPE covers.
type moveEnv struct{ *lifeEnv }

func newMoveEnv(t *testing.T) moveEnv {
	t.Helper()
	e := moveEnv{newLifeEnv(t, "a")}
	e.inventory(false)
	m := ThirdPartyMatch{Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
	if err := e.s.SaveThirdPartyMatches(e.ctx, true, []ThirdPartyMatch{m}); err != nil {
		t.Fatal(err)
	}
	return e
}

// inventory reads the packages again; candidate: apt offers a newer version from a security source.
func (e moveEnv) inventory(candidate bool) {
	e.t.Helper()
	snap := HostSnapshot{Name: "a", ZabbixID: "z-a", PackagesAt: e.clock, Packages: []inventory.Package{{Name: "docker-ce", Version: "1"}}}
	if candidate {
		snap.Upgradable = []inventory.Upgradable{{Name: "docker-ce", Current: "1", Candidate: "2", OriginSuite: "noble-security"}}
	}
	if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{snap}); err != nil {
		e.t.Fatal(err)
	}
}

// scanned is the scanner finding of docker-ce in the SLA tier, fix "" = no fix.
func scanned(tier int, fix string) Finding {
	f := slaFinding("a", "CVE-1", tier, fix)
	f.Pkg, f.Installed, f.SourceName, f.Status = "docker-ce", "1", "", "affected"
	return f
}

// nvd saves the NVD findings: one with the fix 3 and the rating of rated, or none.
func (e moveEnv) nvd(rated ...Finding) {
	e.t.Helper()
	for i := range rated {
		rated[i].Ecosystem, rated[i].FixedVersion = EcoNVDCPE, "3"
	}
	if err := e.s.SaveThirdPartyFindings(e.ctx, rated); err != nil {
		e.t.Fatal(err)
	}
}

// The scanner has no fix and the NVD finding next to it is overdue. The scan then gains a fix, which
// makes the NVD finding redundant: the clock of the NVD finding goes on.
func TestSLAClockKeptWhenScanGainsFix(t *testing.T) {
	t.Parallel()
	e := newMoveEnv(t)
	scan := scanned(0, "")
	e.scan("a", true, nil, scan)
	e.nvd(scanned(0, ""))
	e.advance(400 * day)
	e.scan("a", true, nil, scan)
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Fatalf("overdue under NVD: %+v", o)
	}
	e.advance(day / 24)
	scan.FixedVersion = "2"
	e.scan("a", true, nil, scan)
	if o := e.overdue(AllScope); o.Total != 1 {
		t.Errorf("after the scan gained the fix: %+v", o)
	}
	e.lifeCheck("end", true)
}

// The scanner has no fix, apt offers one and NVD has one: both lives can be overdue. It is one finding,
// counted in the tier that is due first. Without the candidate the scan finding has no fix again.
func TestSLAPairOfSourcesCountsOnce(t *testing.T) {
	t.Parallel()
	e := newMoveEnv(t)
	e.nvd(scanned(0, ""))
	e.advance(400 * day)
	e.inventory(true)
	e.scan("a", true, nil, scanned(0, "")) // new next to the NVD finding: takes over its clock
	check := func(step string) {
		t.Helper()
		if o := e.overdue(AllScope); o.Total != 1 || o.ByTier[0] != 1 || len(o.Items) != 1 {
			t.Errorf("%s: %+v", step, o)
		}
		for _, sort := range []string{"", "cve"} {
			rows, err := e.s.OverdueListScoped(e.ctx, AllScope, slaDays, OverdueFilter{Source: OverdueHosts, Tier: -1, Sort: sort, Limit: 10})
			if err != nil || len(rows) != 1 {
				t.Errorf("%s: list by %q: %+v %v", step, sort, rows, err)
			}
		}
	}
	const noFix = `SELECT COUNT(*) FROM finding_life WHERE ecosystem='os' AND closed_at IS NULL AND fixed_version=''`
	if n := e.count(noFix); n != 0 {
		t.Fatalf("scan life without the inferred fix: %d", n)
	}
	check("both have a fix")
	e.advance(day / 24)
	e.inventory(false)
	if n := e.count(noFix); n != 1 {
		t.Errorf("withdrawn inference stays in the scan life: %d without a fix", n)
	}
	check("candidate gone")
}

// A scan life with an inferred fix takes over the earlier clock of the NVD finding. Neither the scan
// that confirms the fix nor a withdrawn inference may then move it later.
func TestSLACarriedClockNeverMovesLater(t *testing.T) {
	t.Parallel()
	for name, withdrawn := range map[string]bool{"confirmed": false, "withdrawn, then reported": true} {
		t.Run(name, func(t *testing.T) {
			e := newMoveEnv(t)
			e.scan("a", true, nil, scanned(1, ""))
			e.nvd(scanned(1, ""))
			e.advance(400 * day)
			e.inventory(true) // the inferred fix of the scan life starts now
			e.nvd()           // the NVD finding goes and leaves its clock
			if o := e.overdue(AllScope); o.Total != 1 {
				t.Fatalf("overdue after the move: %+v", o)
			}
			if withdrawn {
				e.advance(day / 24)
				e.inventory(false)
			}
			e.advance(day / 24)
			e.scan("a", true, nil, scanned(1, "2"))
			if o := e.overdue(AllScope); o.Total != 1 {
				t.Errorf("after the scan reports the fix: %+v", o)
			}
		})
	}
}

// A finding that misses one scan and comes back keeps its clock, unless its tier changed.
func TestSLAClockKeptOnReopen(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		back, want int // tier of the finding that comes back, overdue then
	}{"same tier": {0, 1}, "other tier": {1, 0}} {
		t.Run(name, func(t *testing.T) {
			e := newLifeEnv(t, "a")
			e.scan("a", true, nil, slaFinding("a", "CVE-1", 0, "2"))
			e.advance(400 * day)
			e.scan("a", true, nil, slaFinding("a", "CVE-1", 0, "2"))
			e.advance(day)
			e.scan("a", true, nil)
			e.advance(day)
			e.scan("a", true, nil, slaFinding("a", "CVE-1", c.back, "2"))
			if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL AND flags&?<>0`, lifeFlagReopened); n != 1 {
				t.Fatalf("reopened lives: %d", n)
			}
			if o := e.overdue(AllScope); o.Total != c.want {
				t.Errorf("after the return: %+v, want %d", o, c.want)
			}
		})
	}
}
