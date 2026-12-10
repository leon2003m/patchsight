package store

import "testing"

// An open deployment of another digest than the container runs (damage from an
// older build) is healed by the next snapshot of the host even when the container
// hash did not change. The healing row is a baseline: no event, no transition.
func TestDeployGapDigestMismatchHealsOnSnapshot(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	c := gapCtr("web-01", 0)
	e.snap(host("host001.example.org", c))
	if _, err := e.s.db.Exec(`INSERT INTO hist_digests(digest, repo, first_seen) VALUES (?, '', 1)`, imgDig(5)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.db.Exec(`UPDATE container_deploy SET digest_id = (SELECT id FROM hist_digests WHERE digest = ?)`, imgDig(5)); err != nil {
		t.Fatal(err)
	}
	if e.deployGap() == 0 {
		t.Fatal("the damage must show")
	}
	e.tick()
	e.snap(host("host001.example.org", c))
	if n := e.deployGap(); n != 0 {
		t.Fatalf("gap after the snapshot = %d", n)
	}
	if n := e.count(`SELECT COALESCE(SUM(deploys),0) FROM daily_host_activity`); n != 0 {
		t.Fatalf("healing counted %d deploy events", n)
	}
	e.verify("after heal")
}

// HistoryHealDeploys (migration 0100's text) repairs every shape of drift, keeps
// rows that match, writes no event, and a second run writes nothing.
func TestHistoryHealDeploys(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	const h = "host001.example.org"
	e.snap(host(h, gapCtr("web-01", 0), gapCtr("web-02", 1), gapCtr("web-03", 2)), host("host002.example.org", gapCtr("web-09", 3)))
	if n, err := e.s.HistoryHealDeploys(e.ctx); err != nil || n != 0 {
		t.Fatalf("heal on a consistent database wrote %d rows: %v", n, err)
	}
	keep := e.count(`SELECT COUNT(*) FROM container_deploy`)
	// damage: web-01 has a wrong digest, web-02 lost its row, web-03 gets a second
	// containers row of another digest, web-09 is gone from a known docker list
	if _, err := e.s.db.Exec(`INSERT INTO hist_digests(digest, repo, first_seen) VALUES (?, '', 1)`, imgDig(7)); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE container_deploy SET digest_id = (SELECT id FROM hist_digests WHERE digest = '` + imgDig(7) + `') WHERE container = 'web-01'`,
		`DELETE FROM container_deploy WHERE container = 'web-02'`,
		`INSERT INTO containers(host,name,image_ref,image_digest,compose_project,state) VALUES ('` + h + `','web-03','r/x:1','` + imgDig(8) + `','','running')`,
		`DELETE FROM containers WHERE name = 'web-09'`,
	} {
		if _, err := e.s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) == 0 {
		t.Fatalf("VerifyHistory must report the damage: %v %v", bad, err)
	}
	e.tick()
	n, err := e.s.HistoryHealDeploys(e.ctx)
	if err != nil || n == 0 {
		t.Fatalf("heal wrote %d rows: %v", n, err)
	}
	e.verify("after heal")
	if e.deployGap() != 0 {
		t.Fatal("gap after heal")
	}
	if got := e.count(`SELECT COUNT(*) FROM containers WHERE name = 'web-03'`); got != 2 {
		t.Fatalf("web-03 rows = %d, want 2 (the heal never changes containers)", got)
	}
	if got := e.count(`SELECT COUNT(*) FROM container_deploy WHERE container = 'web-03' AND to_at IS NULL AND digest_id = (SELECT id FROM hist_digests WHERE digest = ?)`, imgDig(2)); got != 1 {
		t.Fatalf("web-03 open deployment of the kept digest = %d, want 1", got)
	}
	if got := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NOT NULL AND to_after = from_at`); got != 2 {
		t.Fatalf("closed rows = %d, want 2 (web-01, web-09)", got)
	}
	if got := e.count(`SELECT COUNT(*) FROM container_deploy`); got != keep+1 { // web-01 gains one, web-02 is replaced, web-09 only closes
		t.Fatalf("rows = %d, want %d", got, keep+1)
	}
	if got := e.count(`SELECT COALESCE(SUM(deploys),0) FROM daily_host_activity`); got != 0 {
		t.Fatalf("heal counted %d deploy events", got)
	}
	if got := e.count(`SELECT COUNT(*) FROM image_transitions`); got != 0 {
		t.Fatalf("heal wrote %d transitions", got)
	}
	if n, err := e.s.HistoryHealDeploys(e.ctx); err != nil || n != 0 {
		t.Fatalf("second heal wrote %d rows: %v", n, err)
	}
}

// A history that is switched off does nothing.
func TestHistoryHealDeploysDisabled(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	if n, err := e.s.HistoryHealDeploys(e.ctx); err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
