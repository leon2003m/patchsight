package store

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// plan returns the EXPLAIN QUERY PLAN detail lines of q on the read side.
func plan(t *testing.T, s *Store, q string, args ...any) string {
	t.Helper()
	rows, err := queryAll(context.Background(), s.q(), "EXPLAIN QUERY PLAN "+q, func(r *sql.Rows, d *string) error {
		var id, parent, unused int
		return r.Scan(&id, &parent, &unused, d)
	}, args...)
	if err != nil {
		t.Fatalf("explain: %v\n%s", err, q)
	}
	return strings.Join(rows, "\n")
}

// noScan fails when the plan scans one of the tables (a SCAN of the table or its
// alias without an index); a SEARCH or a covering-index scan names an index.
func noScan(t *testing.T, name, p string, tables ...string) {
	t.Helper()
	t.Logf("%s:\n%s", name, p)
	for _, tb := range tables {
		if re := regexp.MustCompile(`(?m)^\s*(SCAN|\|--SCAN|` + "`" + `--SCAN) ` + regexp.QuoteMeta(tb) + `( |$)`); re.MatchString(p) || strings.Contains(p, "SCAN "+tb+"\n") || strings.HasSuffix(p, "SCAN "+tb) {
			t.Errorf("%s: full scan of %s\n%s", name, tb, p)
		}
	}
}

// hostGroups with a host emits a plain host=? that the per-host indexes serve.
func TestHostGroupsHostPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	where, args := FindingFilter{Host: "h01", scope: AllScope}.where(true)
	p := plan(t, s, `SELECT `+findingCols+` FROM findings`+where, args...)
	noScan(t, "hostGroups host=h01", p, "findings")
	// the former text, kept as the baseline: the OR on the bound parameter is a full scan
	old := strings.Replace(where, "host=?1", "(?1='' OR host=?1)", 1)
	t.Logf("before:\n%s", plan(t, s, `SELECT `+findingCols+` FROM findings`+old, args...))
	// without a host nothing narrows the rows: the clause stays constant true
	w2, _ := FindingFilter{scope: AllScope}.where(true)
	if !strings.Contains(w2, "?1=''") || strings.Contains(w2, "host=?1") {
		t.Errorf("no-host clause: %s", w2)
	}
}

// ListFindingsScoped without a host (MCP list_vulns) is the former fold over all
// findings, served from the group tables.
func TestListFindingsPageEqualsFold(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), TenantScope("zzz")} {
		for _, sev := range []string{"", "CRITICAL", "HIGH", "LOW", "UNKNOWN"} {
			name := fmt.Sprint(sc.json(), "/", sev)
			ref, err := s.ListFindingsFilteredScoped(ctx, sc, FindingFilter{Severity: sev}, 1<<30)
			if err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int{1 << 20, 7} {
				got, total, err := s.ListFindingsScoped(ctx, sc, "", sev, limit)
				if err != nil {
					t.Fatal(err)
				}
				want := ref.Findings[:min(limit, len(ref.Findings))]
				if total != ref.Total || len(got) != len(want) {
					t.Fatalf("%s limit %d: total %d/%d rows %d/%d", name, limit, total, ref.Total, len(got), len(want))
				}
				for i := range got {
					g, w := got[i], want[i]
					if g.Host != w.Host || g.Ecosystem != w.Ecosystem || g.Pkg != w.Pkg || g.Installed != w.Installed || g.VulnID != w.VulnID ||
						g.Severity != w.Severity || g.FixedVersion != w.FixedVersion || g.Status != w.Status || g.Title != w.Title ||
						g.AttackVector != w.AttackVector || g.Impact != w.Impact || g.RemoteUnauth != w.RemoteUnauth ||
						g.FirstSeen != w.FirstSeen || g.LastSeen != w.LastSeen {
						t.Fatalf("%s limit %d row %d:\n got %+v\nwant %+v", name, limit, i, g, w)
					}
				}
			}
		}
	}
}

func TestListFindingsPagePlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, `SELECT SUM(n) FROM count_rollup c WHERE c.loc=0 AND c.sc IN (SELECT value FROM json_each(?2)) AND (?1='' OR c.severity=?1)`, "", `["*"]`)
	noScan(t, "total", p, "finding_group_counts", "c") // the rollup has a few rows per scope
	p = plan(t, s, `SELECT COUNT(*) FROM assessments a JOIN finding_groups g ON g.host=a.host AND g.vuln_id=a.vuln_id
 WHERE `+activeAssessSQL("a", "?3")+` AND (?1='' OR g.severity=?1) AND `+hostScopeSQL("g.host", "?2"), "", "null", "x")
	noScan(t, "assessed groups", p, "finding_groups", "g")
}

// status reads the slim proposal_list through the two new indexes.
func TestHostStatusProposalPlans(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, `SELECT host, state, COUNT(*) FROM proposal_list
WHERE (state IN `+activeStates+` OR (state='verified_fixed' AND updated_at >= ?))
GROUP BY host, state`, "2026-01-01")
	noScan(t, "status counts", p, "proposal_list", "proposals")
	if !strings.Contains(p, "proposal_list_state_updated") {
		t.Errorf("status counts do not use proposal_list_state_updated:\n%s", p)
	}
	p = plan(t, s, `SELECT host, state, 1 FROM proposal_list p
WHERE id = (SELECT MAX(id) FROM proposal_list WHERE host = p.host) AND state = 'failed'`)
	noScan(t, "failed flag", p, "proposal_list", "p")
	if !strings.Contains(p, "proposal_list_host_id") {
		t.Errorf("newest proposal of a host does not use proposal_list_host_id:\n%s", p)
	}
	// the host status itself still runs
	if _, err := s.HostStatus(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// the date-D host-event read uses the partial index on the exact kind list.
func TestHostEventsGapPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, histGapEventsSQL, "", int64(1<<40), "null", "")
	noScan(t, "host_events date D", p, "host_events", "e")
	if !strings.Contains(p, "host_events_host_gap") {
		t.Errorf("date-D events do not use host_events_host_gap:\n%s", p)
	}
}

// bulk assess reads the groups of the CVE through finding_groups_vulnid.
func TestBulkAssessGroupPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, `SELECT g.host, CASE g.severity WHEN 'CRITICAL' THEN 0 ELSE 4 END, g.binaries
 FROM finding_groups g INDEXED BY finding_groups_vulnid WHERE g.vuln_id=?1 AND `+hostScopeSQL("g.host", "?2")+` ORDER BY g.host`, "CVE-2026-0001", "null")
	noScan(t, "bulk assess", p, "finding_groups", "g", "findings")
	bv, err := s.BulkViewScoped(context.Background(), AllScope, "CVE-2026-0001")
	if err != nil {
		t.Fatal(err)
	}
	// the same targets as the findings table says
	rows, err := queryAll(context.Background(), s.db, `SELECT DISTINCT host FROM findings WHERE vuln_id='CVE-2026-0001' ORDER BY host`, func(r *sql.Rows, h *string) error { return r.Scan(h) })
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for _, tg := range bv.Targets {
		if tg.Image == "" {
			hosts = append(hosts, tg.Host)
			if !strings.HasPrefix(tg.Detail, "packages: ") {
				t.Errorf("detail %q", tg.Detail)
			}
		}
	}
	if strings.Join(hosts, ",") != strings.Join(rows, ",") {
		t.Errorf("hosts %v, findings say %v", hosts, rows)
	}
}

// the extraction candidates probe the groups of a CVE instead of scanning findings.
func TestExtractionCandidatesPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, `SELECT d.vuln_id, MAX(g.title), d.description, d.hash, MIN(g.sevrank), MAX(g.first_seen) `+extractionFromSQL+` GROUP BY d.vuln_id LIMIT ?2`, "2026-01-01", 5)
	noScan(t, "extraction candidates", p, "findings", "finding_groups", "g")
	if !strings.Contains(p, "finding_groups_vulnid") {
		t.Errorf("no probe of finding_groups_vulnid:\n%s", p)
	}
}

// the act-now host cells are read through the primary key of cve_agg.
func TestActCellHostsPlan(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	p := plan(t, s, `SELECT cells FROM cve_agg WHERE sc=?1 AND ka=1`, "*")
	noScan(t, "act cells", p, "cve_agg")
}
