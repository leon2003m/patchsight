package store

import (
	"context"
	"maps"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// actNowSQLDirect is the act-now count per host over every finding of every container, the way
// hostActNow read it before digest_act: the oracle of TestHostActNowEqualsTheDirectCount. ?1 is nowStr().
func actNowSQLDirect(floor float64) string {
	act := actNowSet(floor)
	host := `SELECT g.host AS host, COUNT(*) AS n FROM finding_groups g WHERE ` + actNowGroupWhere(act) + ` GROUP BY g.host`
	img := `SELECT c.host AS host, COUNT(*) AS n FROM ` + actNowImageFrom + ` WHERE ` + actNowImageWhere(act) + ` GROUP BY c.host`
	return `SELECT host, SUM(n) FROM (SELECT host, n FROM (` + host + `) UNION ALL SELECT host, n FROM (` + img + `)) GROUP BY host`
}

func directHostActNow(t *testing.T, s *Store) map[string]int {
	t.Helper()
	rows, err := s.db.QueryContext(context.Background(), actNowSQLDirect(s.thirdEPSSFloor()), s.nowStr())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var h string
		var n int
		if err := rows.Scan(&h, &n); err != nil {
			t.Fatal(err)
		}
		out[h] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The stored act-now counts of the images and the parts of the host count give the same number as
// the direct count, through scans, feed writes, assessments (host and image), an expiry, a failed
// scan and a prune.
func TestHostActNowEqualsTheDirectCount(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	ctx := context.Background()
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a", ZabbixID: "1", ContainersKnown: true, Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true},
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
			Containers: []inventory.Container{ctr("web", digA, "r/web", ""), ctr("web2", digA, "r/web", ""), ctr("db", digB, "r/db", "")}},
		{Name: "b", ZabbixID: "2", ContainersKnown: true, Lang: &inventory.LangScan{}, Origin: &inventory.Origins{Known: true},
			Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{},
			Containers: []inventory.Container{ctr("web3", digA, "r/web", ""), ctr("skip", digB, "", "no scan")}},
	}); err != nil {
		t.Fatal(err)
	}
	hx(t, e.s, `UPDATE hosts SET tenant_id='t1' WHERE name='a'`)
	hx(t, e.s, `UPDATE hosts SET tenant_id='t2' WHERE name='b'`)
	check := func(step string) {
		t.Helper()
		checkFleet(t, e.s, step)
		got, err := e.s.hostActNow(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := directHostActNow(t, e.s); !maps.Equal(got, want) {
			t.Fatalf("%s: stored parts %v, direct count %v", step, got, want)
		}
		if bad, err := e.s.VerifyAggregates(ctx); err != nil || len(bad) > 0 {
			t.Fatalf("%s: VerifyAggregates %v %v", step, bad, err)
		}
	}
	fixed := func(f Finding, v string) Finding { f.FixedVersion = v; return f }
	vex := func(f Finding, st string) Finding { f.VexStatus = st; return f }
	check("empty")
	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-KEV", DateAdded: "2026-01-01"}, {CVE: "CVE-KEV2", DateAdded: "2026-01-01"}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-EPSS", Score: 0.95, Percentile: 0.99}, {CVE: "CVE-LOW", Score: 0.001, Percentile: 0.1}}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	e.scan(t, "a", fnd("CVE-CRIT", "CRITICAL", "2"), fnd("CVE-KEV", "MEDIUM", "2"), fnd("CVE-EPSS", "LOW", "2"), fnd("CVE-LOW", "LOW", "2"),
		fnd("CVE-NOFIX", "CRITICAL", ""), fnd("CVE-HIGH", "HIGH", "2"), fnd("CVE-ASSESSED", "CRITICAL", "2"))
	e.scan(t, "b", fnd("CVE-KEV", "MEDIUM", "2"), fnd("CVE-CRIT", "CRITICAL", "2"))
	check("host scans")
	save := func(dg, repo string, fs ...Finding) {
		t.Helper()
		if err := e.s.SaveImageScan(ctx, dg, repo+"@"+dg, "db", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	save(digA, "r/web",
		fixed(af("CVE-I-CRIT", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),
		fixed(af("CVE-I-NOW", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),
		fixed(af("CVE-I-PLAIN", "HIGH", VecLocal, PrivLow, ImpactDoS, false), "3"),
		fixed(af("CVE-I-ASSESSED", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),
		vex(fixed(af("CVE-I-LOWERED", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"), "not_affected"), // VEX lowers it
		vex(fixed(af("CVE-KEV", "MEDIUM", VecLocal, PrivLow, ImpactDoS, false), "3"), "not_affected"),                // KEV wins over VEX
		vex(fixed(af("CVE-EPSS", "LOW", VecLocal, PrivLow, ImpactDoS, false), "3"), "fixed"),                         // EPSS wins over VEX
		af("CVE-I-NOFIX", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true))
	save(digB, "r/db",
		fixed(af("CVE-I-CRIT", "CRITICAL", VecNetwork, PrivNone, ImpactCodeExec, true), "3"),
		fixed(af("CVE-KEV2", "LOW", VecLocal, PrivLow, ImpactDoS, false), "3"))
	check("image scans")
	if got, _ := e.s.hostActNow(ctx); got["a"] == 0 || got["b"] == 0 {
		t.Fatalf("the scenario counts nothing: %v", got)
	}
	if f, _ := e.s.ActNowFleetScoped(ctx, AllScope); f.CVEs < 5 || f.Images != 2 {
		t.Fatalf("the scenario counts too little for the fleet: %+v", f)
	}

	assess := func(host, image, cve string) {
		t.Helper()
		in := notAffected(host, cve)
		in.Image = image
		if _, err := e.s.AssessScoped(ctx, AllScope, "tester", in); err != nil {
			t.Fatal(err)
		}
	}
	assess("a", "", "CVE-ASSESSED")
	assess("a", "", "CVE-KEV")
	assess("a", "r/web", "CVE-I-ASSESSED")
	assess("a", "r/web", "CVE-KEV")
	assess("a", "r/db", "CVE-I-CRIT")
	check("assessments")
	// a later assessment of another state takes the not_affected one out of force
	in := notAffected("a", "CVE-KEV")
	in.State, in.Justification = AssessAffected, ""
	if _, err := e.s.AssessScoped(ctx, AllScope, "tester", in); err != nil {
		t.Fatal(err)
	}
	check("assessment replaced")

	if err := e.s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-HIGH", DateAdded: "2026-01-01"}, {CVE: "CVE-I-PLAIN", DateAdded: "2026-01-01"}}, "2026-01-02"); err != nil {
		t.Fatal(err)
	}
	check("feed write")
	save(digA, "r/web", fixed(af("CVE-I-NOW", "HIGH", VecNetwork, PrivNone, ImpactCodeExec, true), "3"))
	check("rescan with fewer findings")
	if err := e.s.SaveImageScanFailure(ctx, digB, "r/db@"+digB, "boom"); err != nil {
		t.Fatal(err)
	}
	check("failed scan")
	*e.clock = e.clock.Add(1000 * 24 * time.Hour)
	check("assessments expired")
	hx(t, e.s, `DELETE FROM containers WHERE image_digest=?`, digB)
	if err := e.s.PruneImages(ctx); err != nil {
		t.Fatal(err)
	}
	check("prune")
}

// the plan of the host part reads the small tables: no scan of the finding rows
func TestHostActNowPlans(t *testing.T) {
	t.Parallel()
	s := open(t)
	act := actNowSet(0.5)
	for name, q := range map[string]string{
		"counts": `SELECT host, SUM(n) FROM finding_group_counts WHERE hasfix=1 AND (sevrank=0 OR tier_rank=0) GROUP BY host`,
		"act": `SELECT g.host, COUNT(*) FROM (` + act + `) a CROSS JOIN finding_groups g INDEXED BY finding_groups_fix_vuln ON g.vuln_id=a.cve
 WHERE g.hasfix=1 AND g.sevrank<>0 AND g.tier_rank<>0 GROUP BY g.host`,
	} {
		p := plan(t, s, q)
		noScan(t, name, p, "finding_groups", "image_findings")
	}
}

// actNowFleetDirect is the count of ActNowFleetScoped as two aggregate queries over every finding of every
// container, the way it was read before the stored lists (digest_act_cve): the oracle of the fleet checks.
func actNowFleetDirect(t *testing.T, s *Store, sc Scope) ActNowFleet {
	t.Helper()
	act := actNowSet(s.thirdEPSSFloor())
	var out ActNowFleet
	scope := func(col string) string { return `AND ` + sc.cond(col, "?2") }
	args := func() []any { return sc.with(s.nowStr(), sc.json()) }
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM (
 SELECT g.vuln_id FROM finding_groups g WHERE `+actNowGroupWhere(act)+` `+scope("g.host")+`
 UNION SELECT f.vuln_id FROM `+actNowImageFrom+` WHERE `+actNowImageWhere(act)+` `+scope("c.host")+`)`, args()...).Scan(&out.CVEs); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(DISTINCT c.image_digest) FROM `+actNowImageFrom+` WHERE `+actNowImageWhere(act)+` `+scope("c.host"), args()...).Scan(&out.Images); err != nil {
		t.Fatal(err)
	}
	return out
}

// checkFleet compares ActNowFleetScoped with the direct count for the fleet, two tenants and one host.
func checkFleet(t *testing.T, s *Store, step string) {
	t.Helper()
	for name, sc := range map[string]Scope{"all": AllScope, "t1": TenantScope("t1"), "t2": TenantScope("t2"), "none": TenantScope("nobody"), "host b": AllScope.only("b")} {
		got, err := s.ActNowFleetScoped(context.Background(), sc)
		if err != nil {
			t.Fatal(err)
		}
		if want := actNowFleetDirect(t, s, sc); got != want {
			t.Fatalf("%s, scope %s: fleet count %+v, direct count %+v", step, name, got, want)
		}
	}
}
