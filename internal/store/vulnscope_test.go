package store

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
)

// tenantCVEs are the CVE ids the hosts of a tenant have, straight from the rows.
func tenantCVEs(t *testing.T, s *Store, tenant string) map[string]bool {
	t.Helper()
	ids, err := queryAll(context.Background(), s.db, `SELECT DISTINCT g.vuln_id FROM finding_groups g JOIN hosts h ON h.name=g.host WHERE h.tenant_id=?1
 UNION SELECT DISTINCT i.vuln_id FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1 JOIN image_findings i ON i.digest=c.image_digest
 JOIN hosts h ON h.name=c.host WHERE c.scan_ref<>'' AND h.tenant_id=?1`,
		func(r *sql.Rows, x *string) error { return r.Scan(x) }, tenant)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// A scope reads only the CVEs of its own hosts, also from the summary rows: the
// empty scope reads nothing, and a host that changes its tenant takes its CVEs along.
func TestSummaryScopesNeverWiden(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	idsOf := func(sc Scope, f CombinedFilter) map[string]bool {
		gl, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if gl.CVEs != len(gl.Groups) {
			t.Fatalf("scope %v: %d CVEs but %d rows", sc, gl.CVEs, len(gl.Groups))
		}
		out := map[string]bool{}
		for _, g := range gl.Groups {
			out[g.VulnID] = true
		}
		return out
	}
	for _, f := range []CombinedFilter{{}, {Priority: TierNow}, {Fix: FixNone}, {FindingFilter: FindingFilter{Severity: "HIGH"}}, {Location: LocContainer}} {
		if got := idsOf(Scope{}, f); len(got) != 0 {
			t.Errorf("the empty scope reads %d CVEs (filter %+v)", len(got), f)
		}
		if got := idsOf(TenantScope("nobody"), f); len(got) != 0 {
			t.Errorf("an unknown tenant reads %d CVEs (filter %+v)", len(got), f)
		}
		for _, tn := range []string{"a", "b"} {
			all := tenantCVEs(t, s, tn)
			for id := range idsOf(TenantScope(tn), f) {
				if !all[id] {
					t.Errorf("tenant %s reads %s, which none of its hosts has (filter %+v)", tn, id, f)
				}
			}
		}
	}
	gl, err := s.ListCVEPage(ctx, Scope{}, CombinedFilter{}, CVESpec{Limit: 10})
	if err != nil || gl.ActNow.CVEs != 0 || gl.ActNow.Hosts != 0 || gl.Findings != 0 {
		t.Errorf("the empty scope's headline: %+v %+v %v", gl.ActNow, gl.Findings, err)
	}
	// h00 (tenant a) moves to tenant b: tenant a loses the CVEs only h00 had
	before := tenantCVEs(t, s, "a")
	snaps := perfSnapshots(t, s)
	for i := range snaps {
		if snaps[i].Name == "h00" {
			snaps[i].TenantID = "b"
		}
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	after := tenantCVEs(t, s, "a")
	if reflect.DeepEqual(before, after) {
		t.Log("the move left the CVE set of tenant a unchanged (other tenant-a hosts have every CVE)")
	}
	for _, tn := range []string{"a", "b"} {
		want := tenantCVEs(t, s, tn)
		got := idsOf(TenantScope(tn), CombinedFilter{})
		for id := range got {
			if !want[id] {
				t.Errorf("after the move tenant %s still reads %s", tn, id)
			}
		}
		if len(got) != len(want) {
			t.Errorf("after the move tenant %s reads %d CVEs, its hosts have %d", tn, len(got), len(want))
		}
	}
	verifyAggregates(t, s, "after the tenant move")
}
