package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// A digest that runs only on hosts of tenant b (and one only on a host without a
// tenant) gives tenant a no row, no count and no CVE in any view, sort, filter,
// search, cve= or host= request (design 2.5). The tenant of a host comes only
// from hosts.tenant_id; the zero scope matches nothing.
func TestImageFactsNeverLeakAcrossTenants(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	snaps := perfSnapshots(t, s)
	dB, dN := "sha256:"+fmt.Sprintf("%064d", 70), "sha256:"+fmt.Sprintf("%064d", 71)
	for i := range snaps {
		var d, cve string
		switch snaps[i].Name {
		case "h04": // tenant b
			d, cve = dB, "CVE-2099-0001"
		case "h02": // no tenant
			d, cve = dN, "CVE-2098-0001"
		default:
			continue
		}
		snaps[i].Containers = append(snaps[i].Containers, inventory.Container{Name: "only-" + snaps[i].Name, ImageRef: "reg.example/team/only:1", ImageDigest: d,
			ScanRef: "reg.example/team/only@" + d, State: "running"})
		_ = cve
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for d, cve := range map[string]string{dB: "CVE-2099-0001", dN: "CVE-2098-0001"} {
		fs := []Finding{{Pkg: "onlylib", Installed: "1", VulnID: cve, Severity: "CRITICAL", Status: "affected", Title: "only", AttackVector: "network", PrivRequired: "none",
			Impact: "code-exec", RemoteUnauth: true, FixedVersion: "2"},
			{Pkg: "onlylib", Installed: "1", VulnID: cve + "9", Severity: "LOW", Status: "affected", Title: "only", AttackVector: "local", PrivRequired: "low", Impact: "dos"}}
		if err := s.SaveImageScan(ctx, d, "reg.example/team/only@"+d, "db", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	verifyAggregates(t, s, "leak world")
	tenantOf := func(host string) string {
		var tn sql.NullString
		if err := s.db.QueryRow(`SELECT tenant_id FROM hosts WHERE name=?`, host).Scan(&tn); err != nil {
			t.Fatal(err)
		}
		return tn.String
	}
	filters := []CombinedFilter{
		{}, {Priority: TierNow}, {Fix: FixAvailable}, {Fix: FixNone}, {Location: LocContainer},
		{FindingFilter: FindingFilter{Severity: "CRITICAL"}},
		{FindingFilter: FindingFilter{RemoteUnauth: true}},
		{FindingFilter: FindingFilter{Query: "onlylib"}},
		{FindingFilter: FindingFilter{Query: "CVE-209"}},
		{CVE: "CVE-2099-0001"}, {CVE: "CVE-2098-0001"},
		{FindingFilter: FindingFilter{Host: "h04"}}, {FindingFilter: FindingFilter{Host: "h02"}},
		{FindingFilter: FindingFilter{Hosts: []string{"h04", "h02", "h00"}}},
		{FindingFilter: FindingFilter{Severity: "CRITICAL", Vector: "network"}, Fix: FixAvailable},
	}
	sorts := []string{"", SortID, SortPriority, SortSeverity, SortHost, SortPackage, SortSeen}
	if raceEnabled {
		sorts = []string{"", SortPackage}
		filters = filters[:12]
	}
	secret := func(s string) bool {
		return strings.Contains(s, "CVE-2099") || strings.Contains(s, "CVE-2098") || s == "onlylib"
	}
	for _, tc := range []struct {
		sc    Scope
		allow map[string]bool // tenants whose hosts may appear
	}{
		{TenantScope("a"), map[string]bool{"a": true}},
		{TenantScope("b"), map[string]bool{"b": true}},
		{TenantScope("a", "b"), map[string]bool{"a": true, "b": true}},
		{Scope{}, map[string]bool{}},
	} {
		for _, f := range filters {
			for _, srt := range sorts {
				for _, desc := range []bool{false, true} {
					pf := f
					pf.Sort, pf.Desc = srt, desc
					gl, l, err := s.ListFindingsPage(ctx, tc.sc, pf, 0, 500)
					if err != nil {
						t.Fatal(err)
					}
					for _, r := range l.Findings {
						if !tc.allow[tenantOf(r.Host)] {
							t.Fatalf("scope %v filter %+v sort %q: row of host %s (tenant %q)", tc.sc, f, srt, r.Host, tenantOf(r.Host))
						}
						if len(tc.sc.Tenants) == 1 && tc.sc.Tenants[0] == "a" && (secret(r.VulnID) || secret(r.Pkg)) {
							t.Fatalf("tenant a reads %s %s", r.VulnID, r.Pkg)
						}
					}
					if len(tc.allow) == 0 && (l.Total != 0 || len(l.Findings) != 0 || gl.CVEs != 0 || gl.ActNow.CVEs != 0 || gl.ActNow.Hosts != 0) {
						t.Fatalf("the zero scope reads %d rows, %d CVEs (filter %+v sort %q)", l.Total, gl.CVEs, f, srt)
					}
				}
			}
			cl, err := s.ListCVEPage(ctx, tc.sc, f, CVESpec{Limit: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			for _, g := range cl.Groups {
				if len(tc.sc.Tenants) == 1 && tc.sc.Tenants[0] == "a" && secret(g.VulnID) {
					t.Fatalf("tenant a reads CVE row %s (filter %+v)", g.VulnID, f)
				}
			}
			if len(tc.allow) == 0 && (len(cl.Groups) != 0 || cl.Findings != 0) {
				t.Fatalf("the zero scope reads CVE rows (filter %+v)", f)
			}
		}
	}
	// tenant a: the counts of the secret CVEs are zero in every cve= and q= request
	for _, f := range []CombinedFilter{{CVE: "CVE-2099-0001"}, {FindingFilter: FindingFilter{Query: "onlylib"}}} {
		gl, l, err := s.ListFindingsPage(ctx, TenantScope("a"), f, 0, 50)
		if err != nil || l.Total != 0 || gl.CVEs != 0 || len(l.Findings) != 0 {
			t.Fatalf("tenant a, filter %+v: %d rows %d CVEs %v", f, l.Total, gl.CVEs, err)
		}
	}
	// tenant b does see its own digest
	if _, l, err := s.ListFindingsPage(ctx, TenantScope("b"), CombinedFilter{CVE: "CVE-2099-0001"}, 0, 50); err != nil || l.Total != 1 {
		t.Fatalf("tenant b reads %d rows of its own CVE: %v", l.Total, err)
	}
	// the cve_agg rows: a tenant row holds only hosts of that tenant
	rows, err := queryAll(ctx, s.db, `SELECT sc, vuln_id FROM cve_agg WHERE sc<>'*'`, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		ds, err := s.DecodeCVEAgg(ctx, r[1], r[0])
		if err != nil || len(ds) != 1 {
			t.Fatalf("%v: %v", r, err)
		}
		for _, c := range ds[0].Cells {
			for _, h := range c.Hosts {
				if tenantOf(h.Host) != r[0] {
					t.Fatalf("cve_agg %s %s holds host %s of tenant %q", r[0], r[1], h.Host, tenantOf(h.Host))
				}
			}
		}
	}
}
