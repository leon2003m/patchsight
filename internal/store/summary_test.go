package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func rawSummary(t *testing.T, e *propEnv, id int64) (text, hash sql.NullString) {
	t.Helper()
	if err := e.s.db.QueryRow(`SELECT ai_summary, ai_summary_hash FROM proposals WHERE id=?`, id).Scan(&text, &hash); err != nil {
		t.Fatal(err)
	}
	return text, hash
}

// A summary describes one target set: when the targets change it is removed at
// once (not shown as current), the proposal is listed for a new summary, and a
// scan that does not change the targets keeps it.
func TestSummaryDroppedWhenTargetsChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	if err := e.s.SetProposalAISummary(ctx, p.ID, p.TargetHash, "about CVE-1"); err != nil {
		t.Fatal(err)
	}
	if got := e.only(t); got.AISummary != "about CVE-1" {
		t.Fatalf("summary not stored: %q", got.AISummary)
	}

	e.scan(t, "a", fnd("CVE-1", "HIGH", "6")) // same targets
	if got := e.only(t); got.AISummary != "about CVE-1" {
		t.Errorf("unchanged targets lost the summary: %q", got.AISummary)
	}

	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"), fnd("CVE-2", "HIGH", "7")) // target set changed
	got := e.only(t)
	if got.TargetHash == p.TargetHash {
		t.Fatal("test setup: target hash did not change")
	}
	if got.AISummary != "" {
		t.Errorf("stale summary shown for the new targets: %q", got.AISummary)
	}
	if text, hash := rawSummary(t, e, p.ID); text.Valid || hash.Valid {
		t.Errorf("stale summary still stored: %+v %+v", text, hash)
	}
	if ps, _ := e.s.OpenProposalsWithoutSummary(ctx, 5); len(ps) != 1 {
		t.Errorf("proposal with a dropped summary not queued: %+v", ps)
	}
}

// A slow LLM answer written for the old target set is refused.
func TestSummaryForOldTargetsIsRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	old := e.only(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "7")) // fixed version changed: new target set
	if err := e.s.SetProposalAISummary(ctx, old.ID, old.TargetHash, "late answer"); !errors.Is(err, ErrSummaryStale) {
		t.Fatalf("err = %v, want ErrSummaryStale", err)
	}
	if text, _ := rawSummary(t, e, old.ID); text.Valid {
		t.Error("stale answer was stored")
	}
	if err := e.s.SetProposalAISummary(ctx, 999, "x", "t"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown proposal: %v", err)
	}
}

// Defence in depth: a summary whose hash is not the current target hash is
// never returned, even if it is still in the row.
func TestSummaryWithForeignHashIsHidden(t *testing.T) {
	t.Parallel()
	e := newPropEnv(t)
	e.scan(t, "a", fnd("CVE-1", "HIGH", "6"))
	p := e.only(t)
	if _, err := e.s.db.Exec(`UPDATE proposals SET ai_summary='old', ai_summary_hash='deadbeef' WHERE id=?`, p.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.only(t); got.AISummary != "" {
		t.Errorf("shown: %q", got.AISummary)
	}
	if ps, _ := e.s.OpenProposalsWithoutSummary(context.Background(), 5); len(ps) != 1 {
		t.Errorf("not queued for regeneration: %+v", ps)
	}
}

// Migration 0011 on a database at 0010: summaries of open proposals have an
// unknown provenance and are hidden; summaries of proposals that left 'open'
// (frozen targets) stay.
func TestSummaryHashMigrationOnPreviousSchema(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0010_notify_backoff.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO proposals(host,template,state,targets,target_hash,ai_summary,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)`
	for _, r := range [][]any{
		{"a", "os_update", "open", "[]", "h1", "open summary", "t", "t"},
		{"b", "os_update", "verified_fixed", "[]", "h2", "closed summary", "t", "t"},
		{"c", "os_update", "open", "[]", "h3", nil, "t", "t"},
	} {
		if _, err := db.Exec(ins, r...); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0010: %v", err)
	}
	defer s.Close()
	ps, err := s.ListProposals(context.Background(), 10)
	if err != nil || len(ps) != 3 {
		t.Fatalf("%+v %v", ps, err)
	}
	got := map[string]string{}
	for _, p := range ps {
		got[p.Host] = p.AISummary
	}
	if got["a"] != "" || got["b"] != "closed summary" || got["c"] != "" {
		t.Errorf("summaries after upgrade: %+v", got)
	}
	todo, _ := s.OpenProposalsWithoutSummary(context.Background(), 10)
	if len(todo) != 2 {
		t.Errorf("open proposals to summarise: %+v", todo)
	}
}
