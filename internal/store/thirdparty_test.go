package store

import (
	"context"
	"testing"

	"patchsight/internal/inventory"
)

const zver = "1:8.0.0-1+debian12"

func thirdEnv(t *testing.T, on bool) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	s.SetThirdPartyRepos(on)
	origin := &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{
		{Name: "zabbix-agent2", Version: zver, Origin: "Zabbix"},
		{Name: "zfix", Version: "1.0", Origin: "Docker"},
		{Name: "libmix", Version: "2.0", Origin: "Zabbix"}, // the other binary of mix is a distro package
		{Name: "orph", Version: "3.0", Origin: "dpkg-status"},
		{Name: "zkev", Version: "4.0", Origin: "Zabbix"},
		{Name: "zepss", Version: "5.0", Origin: "Zabbix"},
		{Name: "zass", Version: "6.0", Origin: "Zabbix"},
	}}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "z", ZabbixID: "1", TenantID: "a", OS: inventory.OS{ID: "debian", Version: "12"}, Origin: origin},
		{Name: "plain", ZabbixID: "2", TenantID: "b", OS: inventory.OS{ID: "debian", Version: "12"}},
	}); err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		orphanFinding("zabbix-agent2", zver, "zabbix", "CVE-A", ""), // third-party, no fix: lowered
		orphanFinding("zkev", "4.0", "zkev", "CVE-B", ""),           // KEV: not lowered
		orphanFinding("zepss", "5.0", "zepss", "CVE-C", ""),         // EPSS above the floor: not lowered
		orphanFinding("zfix", "1.0", "zfix", "CVE-D", "1.1"),        // has a fix: label only
		orphanFinding("zass", "6.0", "zass", "CVE-E", ""),           // human assessment: not lowered
		orphanFinding("orph", "3.0", "orph", "CVE-F", ""),           // dpkg-status: orphaned, not third-party
		orphanFinding("libmix", "2.0", "mix", "CVE-G", ""),          // mixed group
		orphanFinding("mix-bin", "2.0", "mix", "CVE-G", ""),         // (distro binary)
		orphanFinding("zabbix-agent2", zver, "zabbix", "CVE-H", ""), // second CVE, lowered
		{Pkg: "zabbix-agent2", Installed: zver, VulnID: "CVE-L", Severity: "HIGH", Status: "affected", SourceName: "zabbix", SourceVersion: zver}, // not critical: not in the split
	}
	if err := s.SaveScan(ctx, "z", "h", "db", fs); err != nil {
		t.Fatal(err)
	}
	// the same package name on a host without the repository: ordinary
	if err := s.SaveScan(ctx, "plain", "h", "db", []Finding{orphanFinding("zabbix-agent2", zver, "zabbix", "CVE-A", "")}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-B", DateAdded: "2024-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-C", Score: 0.5}, {CVE: "CVE-A", Score: 0.01}}, "d"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "tester", AssessInput{Host: "z", VulnID: "CVE-E", State: AssessInvestigating, Note: "looking"}); err != nil {
		t.Fatal(err)
	}
	return s
}

func thirdSplitOf(t *testing.T, s *Store, host string) [6]int {
	t.Helper()
	hosts, err := s.ListHostsScoped(context.Background(), AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.Name == host {
			if h.CriticalActionable+h.CriticalNoFix+h.CriticalKernelCleanup+h.CriticalRebootNeeded+h.CriticalOrphaned+h.CriticalThirdParty != h.VulnCritical {
				t.Errorf("%s: parts do not add up: %+v", host, h)
			}
			return [6]int{h.CriticalActionable, h.CriticalNoFix, h.CriticalKernelCleanup, h.CriticalRebootNeeded, h.CriticalOrphaned, h.CriticalThirdParty}
		}
	}
	t.Fatalf("host %s missing", host)
	return [6]int{}
}

func TestThirdPartyDerivationAndLowering(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		s := thirdEnv(t, on)
		ctx := context.Background()
		lists := map[string]func(CombinedFilter) (CombinedList, error){
			"fast": func(f CombinedFilter) (CombinedList, error) { return s.ListCombinedScoped(ctx, AllScope, f, 100) },
			"slow": func(f CombinedFilter) (CombinedList, error) { return s.listCombinedSlow(ctx, AllScope, f, 100) },
		}
		for name, list := range lists {
			all, err := list(CombinedFilter{})
			if err != nil {
				t.Fatal(err)
			}
			if all.Total != 10 {
				t.Errorf("on=%v %s: total %d, want 10 (nothing hidden)", on, name, all.Total)
			}
			by := map[string]ListedFinding{}
			for _, f := range all.Findings {
				by[f.Host+"/"+f.VulnID] = f
			}
			for id, want := range map[string]bool{"z/CVE-A": true, "z/CVE-B": true, "z/CVE-C": true, "z/CVE-D": true, "z/CVE-E": true, "z/CVE-H": true, "z/CVE-L": true,
				"z/CVE-F": false, "z/CVE-G": false, "plain/CVE-A": false} {
				f, ok := by[id]
				if !ok {
					t.Errorf("on=%v %s: %s missing", on, name, id)
					continue
				}
				if f.ThirdParty != want {
					t.Errorf("on=%v %s: %s thirdparty=%v, want %v", on, name, id, f.ThirdParty, want)
				}
				if want && f.ThirdPartyOrigin == "" {
					t.Errorf("%s: no origin", id)
				}
			}
			if o := by["z/CVE-D"].ThirdPartyOrigin; o != "Docker" {
				t.Errorf("origin %q, want Docker", o)
			}
			if fx := by["z/CVE-A"].FixText(); fx != ThirdPartyLabel("Zabbix") {
				t.Errorf("fix text %q", fx)
			}
			// lowered: CVE-A, CVE-H and the HIGH CVE-L (the rule is not critical-only), only with the switch on
			for id, f := range by {
				want := on && (id == "z/CVE-A" || id == "z/CVE-H" || id == "z/CVE-L")
				if f.ThirdPartyLowered != want {
					t.Errorf("on=%v %s: %s lowered=%v, want %v", on, name, id, f.ThirdPartyLowered, want)
				}
				if want != (f.Priority() == TierPlan) {
					t.Errorf("on=%v %s: %s priority %s", on, name, id, f.Priority())
				}
			}
			if !on && by["z/CVE-A"].Priority() != TierWatch { // no fix: watch, not lowered
				t.Errorf("switch off: CVE-A priority %s, want watch", by["z/CVE-A"].Priority())
			}
			if on && all.Counts[TierPlan].Host != 3 {
				t.Errorf("%s: plan tier count %+v, want 3 lowered", name, all.Counts[TierPlan])
			}
			only, err := list(CombinedFilter{FindingFilter: FindingFilter{ThirdParty: ThirdOnly}})
			if err != nil {
				t.Fatal(err)
			}
			if len(only.Findings) != 7 {
				t.Errorf("on=%v %s: thirdparty=only has %d rows, want 7", on, name, len(only.Findings))
			}
			for _, f := range only.Findings {
				if !f.ThirdParty {
					t.Errorf("%s: only holds %s", name, f.VulnID)
				}
			}
			none, err := list(CombinedFilter{FindingFilter: FindingFilter{ThirdParty: ThirdNone}})
			if err != nil || len(none.Findings) != 3 {
				t.Errorf("%s: thirdparty=none: %d rows %v", name, len(none.Findings), err)
			}
			q, err := list(CombinedFilter{FindingFilter: FindingFilter{ThirdParty: ThirdOnly, Query: "zabbix"}})
			if err != nil || len(q.Findings) != 3 {
				t.Errorf("%s: thirdparty=only with query: %d rows %v", name, len(q.Findings), err)
			}
		}
		// count split: A and H move from "no fix" to third-party; B, C, E, G stay no fix (E: assessed), F orphaned, D fixable
		want := [6]int{1, 6, 0, 0, 1, 0}
		if on {
			want = [6]int{1, 4, 0, 0, 1, 2}
		}
		if got := thirdSplitOf(t, s, "z"); got != want {
			t.Errorf("on=%v split %v, want %v", on, got, want)
		}
		if got := thirdSplitOf(t, s, "plain"); got != [6]int{0, 1, 0, 0, 0, 0} {
			t.Errorf("on=%v plain split %v", on, got)
		}
	}
}

// The read pool copies the switch, whichever order it and the setter run in.
func TestThirdPartyReadPool(t *testing.T) {
	t.Parallel()
	for _, before := range []bool{true, false} {
		s := open(t)
		if before {
			s.SetThirdPartyRepos(true)
		}
		rp, err := OpenReadPool(s, 2)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = rp.Close() })
		if !before {
			s.SetThirdPartyRepos(true)
		}
		if !rp.thirdOn {
			t.Errorf("pool opened %v the setter: lowering off", map[bool]string{true: "after", false: "before"}[before])
		}
	}
}
