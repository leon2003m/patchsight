package store

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestVulnSearchMatchesRowOracle(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	fs := []Finding{
		{Pkg: `lib_%'"äbc`, Installed: "1", VulnID: "CVE-search-1", Title: `quoted "title" OR pkg`, SourceName: "source-shared", SourceVersion: "1", Ecosystem: EcoDeb, Severity: "HIGH"},
		{Pkg: "sibling-special", Installed: "1", VulnID: "CVE-search-1", Title: "other", SourceName: "source-shared", SourceVersion: "1", Ecosystem: EcoDeb, Severity: "LOW"},
	}
	for _, h := range []string{"h00", "h04"} {
		if err := s.SaveScan(ctx, h, "s", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	var scans []ImageScanInput
	for d := 0; d < 2; d++ {
		dg := fmt.Sprintf("sha256:%064d", d)
		scans = append(scans, ImageScanInput{Digest: dg, Ref: fmt.Sprintf("reg.example/team/app%d@%s", d, dg), DBVersion: "db", Findings: []Finding{{VulnID: "CVE-image-search", Pkg: "image_unique_%", Installed: "1", Title: `image-"quoted"`, Severity: "HIGH"}}})
	}
	if err := s.SaveImageScans(ctx, scans); err != nil {
		t.Fatal(err)
	}
	// Title-only changes must publish the replacement term in the same transaction.
	scans[1].Findings[0].Title = "image-replacement"
	if err := s.SaveImageScans(ctx, scans[1:]); err != nil {
		t.Fatal(err)
	}
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), {}} {
		for _, q := range []string{"", "lib", "_%'", `x' OR 1=1 --`, `a*b`, `"title"`, " OR ", "äbc", "sibling-special", "source-shared", "CVE-search", "ib", "%", "missing-term", "shared\nsibling", "image_unique_%", `image-"quoted"`, "image-replacement"} {
			f := CombinedFilter{FindingFilter: FindingFilter{Query: q}}
			wantCVEs, err := s.listCVEGroupsOracle(ctx, sc, f, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			gotCVEs, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			if gotCVEs.CVEs != wantCVEs.CVEs || gotCVEs.Findings != wantCVEs.Findings {
				t.Fatalf("CVE scope %v query %q: got %d/%d want %d/%d", sc, q, gotCVEs.CVEs, gotCVEs.Findings, wantCVEs.CVEs, wantCVEs.Findings)
			}
			groups := map[string]CVEGroup{}
			for _, g := range wantCVEs.Groups {
				groups[g.VulnID] = plainGroup(g)
			}
			for _, g := range gotCVEs.Groups {
				if !reflect.DeepEqual(plainGroup(g), groups[g.VulnID]) {
					t.Fatalf("CVE scope %v query %q group %s differs: got %+v want %+v", sc, q, g.VulnID, plainGroup(g), groups[g.VulnID])
				}
			}
			for _, sort := range []string{"", SortPackage, SortSeen} {
				f := CombinedFilter{FindingFilter: FindingFilter{Query: q}, Sort: sort}
				want, err := s.listCombinedSlow(ctx, sc, f, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				slices.SortFunc(want.Findings, func(a, b ListedFinding) int {
					ra, rb := rowOfListed(0, 0, &a), rowOfListed(0, 0, &b)
					return f.cmpRows(&ra, &rb)
				})
				_, got, err := s.ListFindingsPage(ctx, sc, f, 0, 10000)
				if err != nil {
					t.Fatalf("query %q: %v", q, err)
				}
				if fmt.Sprint(listedIDs(got.Findings)) != fmt.Sprint(listedIDs(want.Findings)) {
					t.Fatalf("scope %v query %q sort %s: got %v want %v", sc, q, sort, listedIDs(got.Findings), listedIDs(want.Findings))
				}
			}
		}
	}
	// A historical title may remain a candidate, but the live row predicate must
	// reject it after a scan replaces the title.
	fs[0].Title = "replacement"
	if err := s.SaveScan(ctx, "h00", "s2", "db", fs); err != nil {
		t.Fatal(err)
	}
	_, got, err := s.ListFindingsPage(ctx, TenantScope("a"), CombinedFilter{FindingFilter: FindingFilter{Query: `"title"`}}, 0, 100)
	if err != nil || len(got.Findings) != 0 {
		t.Fatalf("old title returned rows: %v %v", got.Findings, err)
	}
	verifyAggregates(t, s, "search updates")
}

func TestSeenDatesAgainstOracle(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	// Several dates per host, overlapping dates across hosts, and parked rows.
	for hi, h := range []string{"h00", "h01", "h03"} {
		var fs []Finding
		for day := 0; day < 3; day++ {
			at := time.Date(2026, 1, 1+day+hi, 0, 0, 0, 0, time.UTC)
			s.SetClock(func() time.Time { return at })
			for j := 0; j < 9; j++ {
				fs = append(fs, Finding{Pkg: fmt.Sprintf("p%d", j), Installed: "1", Ecosystem: EcoDeb, VulnID: fmt.Sprintf("CVE-date-%d-%d", day, j), Severity: "HIGH", FixedVersion: []string{"", "2"}[j%2]})
			}
			if err := s.SaveScan(ctx, h, "d", "db", fs); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.SetClock(func() time.Time { return time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC) })
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), {}} {
		for _, fix := range []string{"", FixNone, FixAvailable, FixParked} {
			for _, desc := range []bool{false, true} {
				f := CombinedFilter{Sort: SortSeen, Desc: desc, Fix: fix, Park: true}
				want, err := s.listCombinedSlow(ctx, sc, f, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				slices.SortFunc(want.Findings, func(a, b ListedFinding) int {
					ra, rb := rowOfListed(0, 0, &a), rowOfListed(0, 0, &b)
					return f.cmpRows(&ra, &rb)
				})
				for _, offset := range []int{0, 7, len(want.Findings) / 2, max(0, len(want.Findings)-8), len(want.Findings)} {
					_, got, err := s.ListFindingsPage(ctx, sc, f, offset, 8)
					if err != nil {
						t.Fatal(err)
					}
					end := min(len(want.Findings), offset+8)
					if fmt.Sprint(listedIDs(got.Findings)) != fmt.Sprint(listedIDs(want.Findings[min(offset, len(want.Findings)):end])) {
						t.Fatalf("scope %v fix %s desc %v offset %d: got %v want %v", sc, fix, desc, offset, listedIDs(got.Findings), listedIDs(want.Findings[min(offset, len(want.Findings)):end]))
					}
				}
			}
		}
	}
	verifyAggregates(t, s, "date counts")
}

func listedIDs(fs []ListedFinding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = fmt.Sprintf("%s/%s/%s/%s/%s", f.Host, f.Container, f.Pkg, f.VulnID, f.Installed)
	}
	return out
}

func TestLargePackageWindowAgainstOracle(t *testing.T) {
	t.Parallel()
	for _, pkg := range []string{"wide-package", "", "pkg' OR 1=1 --"} {
		t.Run("pkg="+pkg, func(t *testing.T) {
			s := perfWorld(t)
			ctx := context.Background()
			fs := make([]Finding, 900)
			for i := range fs {
				fs[i] = Finding{Pkg: pkg, Installed: "1", VulnID: fmt.Sprintf("CVE-wide-%04d", i), Severity: []string{"CRITICAL", "HIGH", "LOW"}[i%3], FixedVersion: []string{"", "2"}[i%2], Ecosystem: EcoDeb}
			}
			if err := s.SaveScan(ctx, "h00", "s", "db", fs); err != nil {
				t.Fatal(err)
			}
			dg := fmt.Sprintf("sha256:%064d", 0)
			if err := s.SaveImageScan(ctx, dg, "reg.example/team/app0@"+dg, "db", 0, fs); err != nil {
				t.Fatal(err)
			}
			for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), {}} {
				for _, desc := range []bool{false, true} {
					for _, fix := range []string{"", FixNone, FixAvailable} {
						f := CombinedFilter{Sort: SortPackage, Desc: desc, Fix: fix, Park: true}
						want, err := s.listCombinedSlow(ctx, sc, f, 1<<20)
						if err != nil {
							t.Fatal(err)
						}
						slices.SortFunc(want.Findings, func(a, b ListedFinding) int {
							ra, rb := rowOfListed(0, 0, &a), rowOfListed(0, 0, &b)
							return f.cmpRows(&ra, &rb)
						})
						for _, off := range []int{0, 550, 1300, max(0, len(want.Findings)-10)} {
							_, got, err := s.ListFindingsPage(ctx, sc, f, off, 10)
							if err != nil {
								t.Fatal(err)
							}
							cut := want.Findings[min(off, len(want.Findings)):min(off+10, len(want.Findings))]
							if !slices.Equal(listedIDs(got.Findings), listedIDs(cut)) {
								t.Fatalf("scope %v desc %v fix %s offset %d: got %v want %v", sc, desc, fix, off, listedIDs(got.Findings), listedIDs(cut))
							}
						}
					}
				}
			}
			verifyAggregates(t, s, "large package window")
		})
	}
}

func TestVulnSearchBoundPhrase(t *testing.T) {
	t.Parallel()
	for _, q := range []string{`lib_%'"äbc`, `x' OR 1=1 --`, `"""`, `a*b`, "", "ab", "a\x00b"} {
		where := searchCandidates("g", q)
		args := searchArgs([]any{"host"}, q)
		if searchPhrase(q) == "" {
			if where != "" || len(args) != 1 {
				t.Fatalf("short or NUL query %q enabled FTS", q)
			}
			continue
		}
		if !strings.Contains(where, "MATCH ?20") || strings.Contains(where, q) {
			t.Fatalf("query %q was not parameterized: %s", q, where)
		}
		if args[19] != `"`+strings.ReplaceAll(q, `"`, `""`)+`"` {
			t.Fatalf("wrong bound phrase: %q", args[19])
		}
		args = rowArgs(args, 11, "candidates", "digests")
		if args[10] != "candidates" || args[11] != "digests" || args[19] != searchPhrase(q) {
			t.Fatal("row arguments overwrote the phrase")
		}
	}
}

func TestVulnSearchPlans(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	for _, scope := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), {}} {
		f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib", scope: scope}}
		where, args := groupWhere(f.FindingFilter, "")
		_, a9 := f.where(false)
		for _, tc := range []struct {
			name, query string
			args        []any
		}{
			{"CVE host", `SELECT g.vuln_id,COUNT(*) FROM finding_groups g` + where + ` GROUP BY g.vuln_id`, args},
			{"findings host", `SELECT g.rowid FROM finding_groups g` + where + ` LIMIT 100`, args},
			{"CVE image", `SELECT i.vuln_id,COUNT(*) FROM image_findings i WHERE` + imageWhereFor("", f.Query) + ` AND +i.digest IN (SELECT value FROM json_each(?12)) GROUP BY i.vuln_id`, searchArgs(append(slices.Clone(a9), "", "", `[]`), f.Query)},
			{"findings image", `SELECT i.rowid FROM image_findings i WHERE` + imageWhereFor("", f.Query) + ` AND i.digest IN (SELECT value FROM json_each(?12)) LIMIT 100`, searchArgs(append(slices.Clone(a9), "", "", `[]`), f.Query)},
		} {
			plans, err := queryAll(ctx, s.q(), "EXPLAIN QUERY PLAN "+tc.query, func(r *sql.Rows, detail *string) error {
				var id, parent, unused int
				return r.Scan(&id, &parent, &unused, detail)
			}, tc.args...)
			if err != nil {
				t.Fatal(err)
			}
			plan := strings.Join(plans, "\n")
			t.Logf("%s scope %v:\n%s", tc.name, scope, plan)
			if !strings.Contains(plan, "vuln_search VIRTUAL TABLE INDEX") {
				t.Fatalf("%s lost the FTS path: %s", tc.name, plan)
			}
		}
	}
}

// Compare the former constant predicates with bound values on the same schema.
// Static baseline strings here are deliberate: production never quotes values.
func TestSeenPackageBoundPlans(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	explain := func(q string, args []any) []string {
		t.Helper()
		rows, err := queryAll(ctx, s.q(), "EXPLAIN QUERY PLAN "+q, func(r *sql.Rows, detail *string) error {
			var id, parent, unused int
			return r.Scan(&id, &parent, &unused, detail)
		}, args...)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	for _, scope := range []Scope{AllScope, TenantScope("a")} {
		f := CombinedFilter{FindingFilter: FindingFilter{scope: scope}, parkCutoff: "2026-01-01"}
		where, args := f.groupWhere()
		args = rowArgs(args, 13, "2026-09-01")
		args = rowArgs(args, 14, 1, 2, 0, 5, "h00")
		stream := where + ` AND NOT ` + parkedSQL(f.parkCutoff) + ` AND NOT EXISTS (SELECT 1 FROM assessments a WHERE a.host=g.host AND a.image='' AND a.vuln_id=g.vuln_id AND a.state='not_affected' AND a.expires_at>?13 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`
		_, a9 := f.where(false)
		cs := &contSide{f: f, pkgBlock: true, pkg: "p0"}
		for _, tc := range []struct {
			name, q, index string
			args           []any
		}{
			{"seen counts", `SELECT c.first_seen,SUM(c.n) FROM finding_group_counts c WHERE ` + countFilterSQL() + ` AND (c.hasfix=1 OR c.first_seen>=?22) GROUP BY c.first_seen`, "SCAN c", rowArgs(a9[:9:9], 22, f.parkCutoff)},
			{"seen grouped", `SELECT g.host,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,COUNT(*) FROM finding_groups g INDEXED BY finding_groups_seen` + stream + ` AND g.first_seen=?21 GROUP BY 1,2,3,4,5`, "finding_groups_seen (first_seen=?)", rowArgs(args, 21, "2026-01-01")},
			{"seen fetch", `SELECT g.rowid,g.pkg FROM finding_groups g INDEXED BY finding_groups_seen` + stream + ` AND g.first_seen=?21 AND g.tier_rank=?14 AND g.sevrank=?15 AND g.remote_unauth=?16 AND g.impact_rank=?17 AND g.host=?18 ORDER BY g.pkg,g.vuln_id,g.installed,g.ecosystem LIMIT 100`, "finding_groups_seen (first_seen=?)", rowArgs(args, 21, "2026-01-01")},
			{"package grouped", `SELECT g.host,g.tier_rank,g.sevrank,g.remote_unauth,g.impact_rank,COUNT(*) FROM finding_groups g` + stream + ` AND g.pkg=?21 GROUP BY 1,2,3,4,5`, "finding_groups_pkg (pkg=?)", rowArgs(args, 21, "p0")},
			{"package fetch", `SELECT g.rowid,g.pkg FROM finding_groups g` + stream + ` AND g.pkg=?21 AND g.tier_rank=?14 AND g.sevrank=?15 AND g.remote_unauth=?16 AND g.impact_rank=?17 AND g.host=?18 ORDER BY g.pkg,g.vuln_id,g.installed,g.ecosystem LIMIT 100`, "finding_groups_order (tier_rank=? AND sevrank=? AND remote_unauth=? AND impact_rank=? AND host=? AND pkg=?)", rowArgs(args, 21, "p0")},
			{"image package grouped", `SELECT i.digest,i.tier_rank,i.sevrank,i.remote_unauth,i.impact_rank,COUNT(*) FROM image_findings i WHERE 1=1` + cs.rowSQL() + ` GROUP BY 1,2,3,4,5`, "image_findings_pkg (pkg=?)", cs.rowArgs(append(slices.Clone(a9), f.CVE))},
			{"image package fetch", `SELECT i.rowid,i.pkg FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest WHERE c.host=?11 AND c.scan_ref<>'' AND i.tier_rank=?12 AND i.sevrank=?13 AND i.remote_unauth=?14 AND i.impact_rank=?15 AND ` + hostScopeSQL("c.host", "?9") + cs.rowSQL() + ` ORDER BY i.pkg,i.vuln_id,c.name,i.installed LIMIT 100`, "image_findings_pkg (pkg=?", cs.rowArgs(append(slices.Clone(a9), f.CVE, "h00", 1, 2, 0, 5))},
		} {
			bound := explain(tc.q, tc.args)
			literal := strings.ReplaceAll(tc.q, "?22", "'2026-01-01'")
			if strings.HasPrefix(tc.name, "seen") {
				literal = strings.ReplaceAll(literal, "?21", "'2026-01-01'")
			} else {
				literal = strings.ReplaceAll(literal, "?21", "'p0'")
			}
			old := explain(literal, tc.args)
			t.Logf("%s scope %v:\n%s", tc.name, scope, strings.Join(bound, "\n"))
			if !slices.Equal(bound, old) {
				t.Errorf("%s plan changed:\nold %v\nbound %v", tc.name, old, bound)
			}
			if !strings.Contains(strings.Join(bound, "\n"), tc.index) {
				t.Errorf("%s lost %s", tc.name, tc.index)
			}
		}
	}
}
