package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// A NVD finding that a scan made redundant is back with the scan that stops reporting the CVE, without a match run.
// The CVE stays one open episode of the patch history, and it never counts twice.
func TestScanRestoresSuppressedThirdPartyFinding(t *testing.T) {
	// matcher first: the finding is moved away by a scan. scan first: the matcher leaves it out.
	for name, scanFirst := range map[string]bool{"matcher first": false, "scan first": true} {
		t.Run(name, func(t *testing.T) {
			e := newLifeEnv(t, "a")
			if err := e.s.ReplaceSnapshot(e.ctx, []HostSnapshot{{Name: "a", ZabbixID: "1", PackagesAt: e.clock,
				Packages: []inventory.Package{{Name: "docker-ce", Version: "1"}}}}); err != nil {
				t.Fatal(err)
			}
			m := ThirdPartyMatch{Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
			if err := e.s.SaveThirdPartyMatches(e.ctx, true, []ThirdPartyMatch{m}); err != nil {
				t.Fatal(err)
			}
			nvd := []Finding{{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}
			scan := Finding{Host: "a", Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}
			match := func() {
				t.Helper()
				if err := e.s.SaveThirdPartyFindings(e.ctx, nvd); err != nil {
					t.Fatal(err)
				}
			}
			check := func(step, eco string) {
				t.Helper()
				var got string
				if err := e.s.db.QueryRow(`SELECT COALESCE(group_concat(ecosystem), '') FROM findings WHERE host='a' AND vuln_id='CVE-1'`).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != eco {
					t.Errorf("%s: findings of %q, want %q", step, got, eco)
				}
				if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE vuln_id='CVE-1' AND closed_at IS NULL`); n != 1 {
					t.Errorf("%s: %d open lives", step, n)
				}
				if n := e.count(`SELECT COALESCE(SUM(opened), 0) FROM daily_host_activity`); n != 1 {
					t.Errorf("%s: %d opened episodes", step, n)
				}
				if n := e.count(`SELECT matched FROM third_party_matches`); n != 1 {
					t.Errorf("%s: the package waits for a match", step)
				}
				if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE flags & ?1 <> 0`, lifeFlagReopened); n != 0 {
					t.Errorf("%s: %d lives flagged reopened, the CVE never went away", step, n)
				}
				e.lifeCheck(step, true)
			}
			if scanFirst {
				e.scan("a", true, nil, scan)
				match()
			} else {
				e.scan("a", true, nil)
				match()
				e.advance(time.Hour)
				e.scan("a", true, nil, scan)
			}
			check("both report it", EcoOS)
			for range 2 {
				e.advance(time.Hour)
				e.scan("a", true, nil)
				check("the scan stops", EcoNVDCPE)
				e.advance(time.Hour)
				match() // no difference to write
				check("next match", EcoNVDCPE)
				e.advance(time.Hour)
				e.scan("a", true, nil, scan)
				check("the scan reports it again", EcoOS)
			}
			// NVD stops matching while the scan reports the CVE: nothing comes back.
			nvd = nil
			match()
			e.advance(time.Hour)
			e.scan("a", true, nil)
			if n := e.count(`SELECT COUNT(*) FROM findings WHERE vuln_id='CVE-1'`); n != 0 {
				t.Errorf("%d findings of a CVE that nothing reports", n)
			}
			// Now the CVE was gone: seen again, it is a reopen.
			e.advance(time.Hour)
			e.scan("a", true, nil, scan)
			if n := e.count(`SELECT COUNT(*) FROM finding_life WHERE closed_at IS NULL AND flags & ?1 <> 0`, lifeFlagReopened); n != 1 {
				t.Errorf("%d open lives flagged reopened after the CVE was gone", n)
			}
		})
	}
}

// A host that leaves the inventory loses its NVD findings to PruneScans. Back before the next match round, its
// third-party packages are not covered until that round.
func TestReturnedHostThirdPartyNotCoveredUntilMatch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	other := HostSnapshot{Name: "b", ZabbixID: "2"}
	host := HostSnapshot{Name: "a", ZabbixID: "1", PackagesAt: time.Now(),
		Packages: []inventory.Package{{Name: "docker-ce", Version: "1"}},
		Origin:   &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{{Name: "docker-ce", Version: "1", Origin: "download.docker.com"}}}}
	replace := func(hs ...HostSnapshot) {
		t.Helper()
		if err := s.ReplaceSnapshot(ctx, hs); err != nil {
			t.Fatal(err)
		}
	}
	match := func() {
		t.Helper()
		ps, err := s.ThirdPartyPackages(ctx)
		if err != nil || len(ps) != 1 {
			t.Fatalf("packages: %+v %v", ps, err)
		}
		m := ThirdPartyMatch{InventoryKey: ps[0].InventoryKey, Host: "a", Name: "docker-ce", Version: "1", Upstream: "1", CPEs: []string{"a:docker:docker"}}
		if err := s.SaveThirdPartyMatches(ctx, true, []ThirdPartyMatch{m}); err != nil {
			t.Fatal(err)
		}
		f := Finding{Host: "a", Ecosystem: EcoNVDCPE, Pkg: "docker-ce", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}
		if err := s.SaveThirdPartyFindings(ctx, []Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, covered bool, findings int) {
		t.Helper()
		c, err := s.HostThirdPartyCoverageScoped(ctx, AllScope, "a")
		if err != nil {
			t.Fatal(err)
		}
		if got := c[[2]string{"docker-ce", "1"}]; got.Covered != covered {
			t.Errorf("%s: covered=%v (%s), want %v", step, got.Covered, got.Text, covered)
		}
		if n := hcount(t, s, `SELECT COUNT(*) FROM findings WHERE host='a'`); n != findings {
			t.Errorf("%s: %d findings, want %d", step, n, findings)
		}
	}
	replace(host, other)
	if err := s.SaveNVD(ctx, "a:docker:docker", nil, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "a", "h", "v", nil); err != nil {
		t.Fatal(err)
	}
	match()
	check("matched", true, 1)
	replace(other)
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	replace(host, other)
	check("returned", false, 0)
	match()
	check("next match", true, 1)
}
