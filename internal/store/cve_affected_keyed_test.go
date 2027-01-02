package store

import (
	"context"
	"fmt"
	"testing"

	"patchsight/internal/inventory"
)

// The sorts package, location and installed of the table "Affected here" are read in SQL. The fixture has what makes them
// differ from the plain columns: groups whose display name is the source package, container rows in two tenants with image
// references that sort differently from the container names, equal keys, and assessed rows.
// keyedAffectedEnv builds the CVE "CVE-K" on host groups (with and without a source name) and on container rows, in two tenants.
func keyedAffectedEnv(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	mk := func(name, tenant string, cs ...inventory.Container) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: name, TenantID: tenant, ContainersKnown: true, Containers: cs,
			Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true}, Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}}
	}
	c1, c2, c3 := ctr("zeta", digA, "r/web", ""), ctr("alpha", digB, "r/db", ""), ctr("mid", digA, "r/web", "")
	c1.ImageRef, c2.ImageRef, c3.ImageRef = "r/b:1", "r/z:1", "r/a:1"
	snaps := []HostSnapshot{mk("p00", "a"), mk("p01", "a"), mk("p02", "b"), mk("p03", ""), mk("p04", "a", c1, c2), mk("p05", "b", c3), mk("p06", "", c2)}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		f := Finding{Pkg: []string{"libssl3", "openssl", "libc6", "libc-bin"}[i], Installed: []string{"1.1-2", "1.10-1", "1.1-10", "1.1-2"}[i], VulnID: "CVE-K",
			Severity: "HIGH", Status: "affected", Title: "t", AttackVector: VecNetwork, PrivRequired: PrivNone, Impact: ImpactCodeExec, RemoteUnauth: i%2 == 0,
			FixedVersion: []string{"", "2", "2", ""}[i]}
		if i != 1 { // a source name that differs from the package, one that is the package
			f.SourceName, f.SourceVersion = []string{"openssl", "", "glibc", "glibc"}[i], f.Installed
		}
		if err := s.SaveScan(ctx, fmt.Sprintf("p%02d", i), "h", "db", []Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	fix := func(f Finding, pkg, inst string) Finding {
		f.Pkg, f.Installed, f.FixedVersion = pkg, inst, "9"
		return f
	}
	for _, scan := range []struct {
		dig, ref string
		fs       []Finding
	}{
		{digA, "r/web@" + digA, []Finding{fix(af("CVE-K", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true), "zlib", "1.2"), af("CVE-K", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false)}},
		{digB, "r/db@" + digB, []Finding{fix(af("CVE-K", "LOW", VecLocal, PrivLow, ImpactDoS, false), "bash", "5.1")}},
	} {
		if err := s.SaveImageScan(ctx, scan.dig, scan.ref, "db", 0, scan.fs); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestCVEAffectedKeyedSortsEqualSlowPath(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	// not parallel: the test flips the package-wide useAffectedFast switch
	s := keyedAffectedEnv(t)
	ctx := context.Background()
	scopes := map[string]Scope{"all": AllScope, "a": TenantScope("a"), "ab": TenantScope("a", "b"), "none": TenantScope("zz")}
	check := func(step string) {
		t.Helper()
		for name, sc := range scopes {
			for _, sk := range []string{AffPackage, AffLocation, AffInstalled, AffStatus, AffFixed, AffHost, AffSeen} {
				for _, desc := range []bool{false, true} {
					for _, per := range []int{2, 5, 100} {
						for off := 0; off < 14; off += per {
							spec := CVEAffectedSpec{Sort: sk, Desc: desc, Offset: off, Limit: per}
							fast, nf, err := s.CVEAffectedPage(ctx, sc, "CVE-K", spec)
							if err != nil {
								t.Fatal(err)
							}
							useAffectedFast = false
							slow, ns, err := s.CVEAffectedPage(ctx, sc, "CVE-K", spec)
							useAffectedFast = true
							if err != nil {
								t.Fatal(err)
							}
							if nf != ns || len(fast) != len(slow) {
								t.Fatalf("%s %s %+v: total %d/%d rows %d/%d", step, name, spec, nf, ns, len(fast), len(slow))
							}
							for i := range fast {
								if a, b := affectedKeyOf(fast[i])+"|"+fast[i].ImageRef, affectedKeyOf(slow[i])+"|"+slow[i].ImageRef; a != b {
									t.Fatalf("%s %s %+v row %d: fast %s, slow %s", step, name, spec, i, a, b)
								}
							}
						}
					}
				}
			}
		}
	}
	check("start")
	if _, err := s.AssessScoped(ctx, AllScope, "admin", AssessInput{Host: "p01", VulnID: "CVE-K", State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	check("assessed")
	rows, total, err := s.CVEAffectedPage(ctx, AllScope, "CVE-K", CVEAffectedSpec{Sort: AffLocation, Limit: 100})
	if err != nil || total < 8 {
		t.Fatalf("rows %d %v", total, err)
	}
	ctrRows := 0
	for _, r := range rows {
		if r.Container != "" {
			ctrRows++
		}
	}
	if ctrRows == 0 {
		t.Fatal("the fixture has no container row")
	}
}
