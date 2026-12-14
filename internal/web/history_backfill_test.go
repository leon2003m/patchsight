package web

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"
)

// TestHistoryBackfilledLabels: lives and package changes rebuilt from a past
// verified_fixed proposal (H10) carry a visible "backfilled" tag with an
// explanation in the host History tab, the CVE timeline (lives table and date-D
// list) and the day view; tenant scoping still applies to them.
func TestHistoryBackfilledLabels(t *testing.T) {
	t.Parallel()
	e := newHistEnv(t)
	db, err := sql.Open("sqlite", "file:"+e.path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rfc := func(d int, h int) string {
		return e.base.Add(time.Duration(d)*24*time.Hour + time.Duration(h)*time.Hour).Format(time.RFC3339Nano)
	}
	exec := func(q string, a ...any) {
		t.Helper()
		if _, err := db.Exec(q, a...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for _, h := range []string{"alpha-1", "bravo-1"} {
		exec(`INSERT INTO approvals(host,template,params,requested_by,created_at,status,task_id) VALUES (?,?,?,?,?,?,?)`, h, "os_update", "{}", "u", rfc(1, 0), "success", 88)
		exec(`INSERT INTO proposals(host,template,state,targets,target_hash,approval_id,task_finished_at,created_at,updated_at) VALUES (?,?,?,?,?,(SELECT MAX(id) FROM approvals),?,?,?)`,
			h, "os_update", "verified_fixed",
			`[{"vuln_id":"CVE-2026-7000","pkg":"zlib1g","installed":"1.0","fixed_version":"1.1","severity":"HIGH"}]`, "x", rfc(1, 1), rfc(0, 12), rfc(3, 0))
		exec(`INSERT INTO proposal_events(proposal_id,ts,actor,from_state,to_state,detail) VALUES ((SELECT MAX(id) FROM proposals),?,?,?,?,?)`,
			rfc(3, 0), "system", "awaiting_rescan", "verified_fixed", "x")
	}
	st, err := e.st.HistoryBackfillPast(context.Background())
	if err != nil || st.Lives != 2 {
		t.Fatalf("backfill: %+v %v", st, err)
	}
	rng := "from=" + e.day(0) + "&to=" + e.day(10)

	b := e.get(t, histA, "/hosts/alpha-1/history?"+rng+"&view=pkgs", 200) + e.get(t, histA, "/hosts/alpha-1/history?"+rng+"&view=findings", 200)
	for _, s := range []string{"(backfilled)", "Rebuilt later from a past PatchSight fix", "zlib1g", "CVE-2026-7000", "run #88"} {
		if !strings.Contains(b, s) {
			t.Errorf("host history lacks %q", s)
		}
	}
	if strings.Count(b, "(backfilled)") < 2 { // the package change and the closed life
		t.Errorf("backfilled tags on the host tab: %d", strings.Count(b, "(backfilled)"))
	}

	b = e.get(t, histA, "/cves/CVE-2026-7000/timeline", 200)
	if !strings.Contains(b, "(backfilled)") || !strings.Contains(b, "approximate") || !strings.Contains(b, "alpha-1") {
		t.Errorf("CVE timeline lacks the backfilled tag: %v", strings.Contains(b, "(backfilled)"))
	}
	if strings.Contains(b, "bravo-1") {
		t.Error("tenant a sees the backfilled life of bravo-1")
	}
	// on a date inside the window the life is "known open", tagged
	b = e.get(t, histA, "/cves/CVE-2026-7000/timeline?date="+e.day(2), 200)
	if !strings.Contains(b, "(backfilled)") {
		t.Error("date-D list lacks the backfilled tag")
	}

	b = e.get(t, histA, "/history/day?date="+e.day(3), 200)
	if !strings.Contains(b, "backfilled") || !strings.Contains(b, "1 finding(s) were fixed on that day") {
		t.Errorf("day view lacks the backfilled note")
	}
	if b := e.get(t, histG, "/history/day?date="+e.day(3), 200); !strings.Contains(b, "2 finding(s) were fixed on that day") {
		t.Error("global viewer: both lives expected")
	}
	if b := e.get(t, histA, "/history/day?date="+e.day(5), 200); strings.Contains(b, "were fixed on that day") {
		t.Error("note on a day without backfilled fixes")
	}
}
