package store

import (
	"fmt"
	"testing"
)

// The scan hook groups in Go, the backfill reads image_findings: both give the
// same lives (tier and severity from the stored generated columns).
func TestHistoryImageGroupsMatchStoredRows(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(0)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	a := ifnd("CVE-1", "libx", "2", "HIGH", "3")
	b := ifnd("CVE-1", "libx", "1", "CRITICAL", "")
	c := ifnd("CVE-2", "liby", "1", "LOW", "")
	c.AttackVector, c.Impact = "local", "dos"
	u := ifnd("CVE-3", "libz", "1", "MEDIUM", "")
	u.AttackVector, u.Impact = "", ""
	fs := []Finding{a, b, a, c, u}
	e.scan(d, nil, fs...)
	rows := func(q string) string {
		r, err := e.s.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Close() }()
		out := ""
		for r.Next() {
			var v, p, i, f string
			var s, tr int
			if err := r.Scan(&v, &p, &i, &s, &tr, &f); err != nil {
				t.Fatal(err)
			}
			out += fmt.Sprint(v, p, i, s, tr, f, ";")
		}
		return out
	}
	hook := rows(`SELECT vuln_id, pkg, installed, sevrank, tier_rank, fixed_version FROM image_life ORDER BY vuln_id, pkg`)
	if hook == "" {
		t.Fatal("no lives")
	}
	// backfill path on a copy of the state: clear lives and rebuild from the table
	if _, err := e.s.db.Exec(`DELETE FROM image_life`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.db.Exec(`DELETE FROM history_state`); err != nil {
		t.Fatal(err)
	}
	if err := e.s.HistoryBackfillImages(e.ctx); err != nil {
		t.Fatal(err)
	}
	if got := rows(`SELECT vuln_id, pkg, installed, sevrank, tier_rank, fixed_version FROM image_life ORDER BY vuln_id, pkg`); got != hook {
		t.Fatalf("hook %q\nbackfill %q", hook, got)
	}
}

// A retention prune that removed the open lives of a digest does not leave an
// unchanged rescan out of sync; a limited scan makes the next clean one close.
func TestHistoryImageResyncAfterPruneAndLimits(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(0)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	f1, f2 := ifnd("CVE-1", "libx", "1", "HIGH", ""), ifnd("CVE-2", "liby", "1", "LOW", "")
	e.scan(d, nil, f1, f2)
	if _, err := e.s.db.Exec(`DELETE FROM image_life`); err != nil {
		t.Fatal(err)
	}
	e.tick()
	e.scan(d, nil, f1, f2)
	e.lifeCheck("after prune")
	e.tick()
	e.scan(d, []string{LimitOSEOL}, f1) // limited: f2 stays open
	e.tick()
	e.scan(d, nil, f1) // clean, same findings as the limited one: must close f2
	e.lifeCheck("after limits")
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE vuln_id='CVE-2' AND reason=3`); n != 1 {
		t.Fatalf("CVE-2 not closed: %d", n)
	}
	e.verify("resync")
}
