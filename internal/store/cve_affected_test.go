package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// affectedEnv builds one CVE ("CVE-1") on many hosts of two tenants and of none: open rows with and without a fix,
// parked rows (no fix for more than 30 days), a host with a reboot pending, and several assessed rows.
func affectedEnv(t *testing.T, nHosts int) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	clock := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	s.SetParkDays(30)
	yes := true
	snaps := []HostSnapshot{{Name: "rb", ZabbixID: "rb", TenantID: "a", RebootRequired: &yes, OS: inventory.OS{ID: "ubuntu", Version: "24.04"}, Packages: kernelPkgs()}}
	for i := 0; i < nHosts; i++ {
		tn := []string{"a", "b", ""}[i%3]
		snaps = append(snaps, HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i), TenantID: tn})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	scan := func(late bool) {
		for i := 0; i < nHosts; i++ {
			fix := ""
			if i%3 != 0 {
				fix = fmt.Sprintf("2.%d", i%4)
			}
			fs := []Finding{{Pkg: fmt.Sprintf("lib%d", i%5), Installed: fmt.Sprintf("1.%d", i%3), VulnID: "CVE-1", Severity: []string{"HIGH", "CRITICAL", "LOW"}[i%3],
				FixedVersion: fix, Status: "affected", Title: "t", AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec, RemoteUnauth: i%2 == 0}}
			if late && i%4 == 0 {
				fs = append(fs, Finding{Pkg: "libnew", Installed: "1", VulnID: "CVE-1", Severity: "MEDIUM", Status: "affected", Title: "t", AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactDoS})
			}
			if err := s.SaveScan(ctx, fmt.Sprintf("h%02d", i), "h", "db", fs); err != nil {
				t.Fatal(err)
			}
		}
	}
	scan(false)
	clock = clock.Add(40 * 24 * time.Hour)
	scan(true)
	k := func(abi, src, fixed string) Finding {
		return Finding{Pkg: "linux-image-6.8.0-" + abi + "-generic", Installed: src, VulnID: "CVE-1", Severity: "CRITICAL", FixedVersion: fixed,
			Status: "affected", SourceName: "linux", SourceVersion: src, AttackVector: VecLocal, PrivRequired: PrivLow, Impact: ImpactPrivesc}
	}
	if err := s.SaveScan(ctx, "rb", "h", "db", []Finding{k("85", srcOld, "6.8.0-86.87"), k("87", srcNew, "6.8.0-90.91")}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"h02", "h05", "h09", "h11"} {
		if _, err := s.AssessScoped(ctx, AllScope, "admin", AssessInput{Host: h, VulnID: "CVE-1", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func affectedKeyOf(r CVEAffectedRow) string {
	return fmt.Sprintf("%s|%s|%s|%s|%s|%d", r.Host, r.Container, r.Pkg, r.Installed, r.FixedVersion, r.Rank)
}

// TestCVEAffectedPageEqualsSlowPath: for every sort, direction and page the paged read gives the rows the slow path
// (every row read and sorted in Go) gives, for all hosts, each tenant, two tenants and a scope of no tenant.
func TestCVEAffectedPageEqualsSlowPath(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	// not parallel: the test flips the package-wide useAffectedFast switch
	s := affectedEnv(t, 24)
	ctx := context.Background()
	scopes := map[string]Scope{"all": AllScope, "a": TenantScope("a"), "ab": TenantScope("a", "b")}
	check := func(step string) {
		t.Helper()
		for name, sc := range scopes {
			for _, sort := range []string{"", AffHost, AffLocation, AffPackage, AffInstalled, AffFixed, AffStatus, AffSeen} {
				for _, desc := range []bool{false, true} {
					for _, per := range []int{3, 10, 1000} {
						for off := 0; off < 40; off += per {
							spec := CVEAffectedSpec{Sort: sort, Desc: desc, Offset: off, Limit: per}
							fast, nf, err := s.CVEAffectedPage(ctx, sc, "CVE-1", spec)
							if err != nil {
								t.Fatal(err)
							}
							useAffectedFast = false
							slow, ns, err := s.CVEAffectedPage(ctx, sc, "CVE-1", spec)
							useAffectedFast = true
							if err != nil {
								t.Fatal(err)
							}
							if nf != ns || len(fast) != len(slow) {
								t.Fatalf("%s %s %+v: total %d/%d rows %d/%d", step, name, spec, nf, ns, len(fast), len(slow))
							}
							for i := range fast {
								if affectedKeyOf(fast[i]) != affectedKeyOf(slow[i]) {
									t.Fatalf("%s %s %+v row %d: fast %s, slow %s", step, name, spec, i, affectedKeyOf(fast[i]), affectedKeyOf(slow[i]))
								}
							}
						}
					}
				}
			}
		}
	}
	check("start")
	// the table has all four kinds of status
	rows, _, err := s.CVEAffectedPage(ctx, AllScope, "CVE-1", CVEAffectedSpec{Sort: AffStatus, Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]int{}
	for _, r := range rows {
		seen[r.Rank]++
	}
	for rank := 0; rank <= 3; rank++ {
		if seen[rank] == 0 {
			t.Fatalf("no row of status rank %d: %v", rank, seen)
		}
	}
	// a change of the hosts and an assessment that goes away change both reads alike
	if err := s.SaveScan(ctx, "h04", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "admin", AssessInput{Host: "h03", VulnID: "CVE-1", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	check("after changes")
	s.now = func() time.Time { return time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC) } // the assessments expire
	check("after expiry")
}
