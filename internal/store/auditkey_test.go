package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/secret"
)

func auditKey(c string) secret.Secret { return secret.New(strings.Repeat(c, 40)) }

func dropAuditTriggers(t *testing.T, s *Store) {
	t.Helper()
	for _, trg := range []string{"audit_log_no_update", "audit_log_no_delete"} {
		if _, err := s.db.Exec(`DROP TRIGGER ` + trg); err != nil {
			t.Fatal(err)
		}
	}
}

// rewriteFrom edits row `from` and recomputes the chain from there with the
// public algorithm (plain SHA-256), as a database writer without the key can.
// keyed is the value written into the keyed column of the rewritten rows.
func rewriteFrom(t *testing.T, s *Store, from int64, keyed bool) {
	t.Helper()
	dropAuditTriggers(t, s)
	rows, err := s.db.Query(`SELECT id,ts,actor,action,target,params,prev_hash,hash,keyed FROM audit_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var all []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Params, &e.PrevHash, &e.Hash, &e.Keyed); err != nil {
			t.Fatal(err)
		}
		all = append(all, e)
	}
	_ = rows.Close()
	prev := genesisHash
	for _, e := range all {
		if e.ID < from {
			prev = e.Hash
			continue
		}
		if e.ID == from {
			e.Actor = "forged"
		}
		e.PrevHash, e.Keyed = prev, keyed
		e.Hash = computeHash(e)
		if _, err := s.db.Exec(`UPDATE audit_log SET actor=?, prev_hash=?, hash=?, keyed=? WHERE id=?`,
			e.Actor, e.PrevHash, e.Hash, e.Keyed, e.ID); err != nil {
			t.Fatal(err)
		}
		prev = e.Hash
	}
}

// The audit finding: without a key, a writer can edit a row, recompute the
// chain and pass Verify. (Documents the limit of the unkeyed mode.)
func TestAuditUnkeyedChainCanBeRecomputed(t *testing.T) {
	t.Parallel()
	s := open(t)
	fill(t, s, 5)
	rewriteFrom(t, s, 3, false)
	if err := s.Verify(context.Background()); err != nil {
		t.Fatalf("unkeyed mode is expected to accept a recomputed chain: %v", err)
	}
	if s.AuditKeyed() {
		t.Fatal("unkeyed store reports a key")
	}
}

// The same attack against a keyed chain fails, whichever way the forger
// labels the rewritten rows.
func TestAuditKeyedChainResistsRecomputation(t *testing.T) {
	t.Parallel()
	for name, keyed := range map[string]bool{"labelled keyed": true, "labelled unkeyed": false} {
		for _, from := range []int64{1, 3, 6} {
			t.Run(fmt.Sprintf("%s from row %d", name, from), func(t *testing.T) {
				s := open(t)
				if err := s.SetAuditKey(auditKey("k")); err != nil {
					t.Fatal(err)
				}
				fill(t, s, 6)
				if err := s.Verify(context.Background()); err != nil {
					t.Fatal(err)
				}
				rewriteFrom(t, s, from, keyed)
				if err := s.Verify(context.Background()); err == nil {
					t.Fatalf("forged chain from row %d accepted", from)
				}
			})
		}
	}
}

func TestAuditKeyedRowsAreMarkedAndVerify(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	if err := s.SetAuditKey(auditKey("k")); err != nil {
		t.Fatal(err)
	}
	fill(t, s, 3)
	es, _ := s.AuditList(ctx, 10)
	for _, e := range es {
		if !e.Keyed || e.Hash == computeHash(e) {
			t.Errorf("row %d is not keyed: %+v", e.ID, e)
		}
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAuditKey(secret.New("short")); err == nil {
		t.Error("short key accepted")
	}
}

// A key change, a removed key and a key on a chain that never had one are all
// reported, never silently accepted.
func TestAuditKeyChangeIsNotSilent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	_ = s.SetAuditKey(auditKey("a"))
	fill(t, s, 3)

	_ = s.SetAuditKey(auditKey("b"))
	if err := s.Verify(ctx); err == nil || !strings.Contains(err.Error(), "key") {
		t.Errorf("changed key: %v", err)
	}

	s.auditKey = nil
	if err := s.Verify(ctx); !errors.Is(err, ErrAuditKeyMissing) {
		t.Errorf("removed key: %v", err)
	}
	if err := s.Audit(ctx, "u", "a", "t", ""); !errors.Is(err, ErrAuditKeyMissing) {
		t.Errorf("unkeyed append on a keyed chain: %v", err)
	}
	if n := len(mustList(t, s)); n != 3 {
		t.Errorf("rows after refused append: %d", n)
	}

	// A key on a chain that has none, without anchoring first: not verified.
	u := open(t)
	fill(t, u, 2)
	_ = u.SetAuditKey(auditKey("a"))
	if err := u.Verify(ctx); err == nil {
		t.Error("key without a keyed row accepted")
	}
}

func mustList(t *testing.T, s *Store) []AuditEntry {
	t.Helper()
	es, err := s.AuditList(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// Turning the key on for an existing chain: old rows keep verifying, the first
// keyed row covers them, and tampering with an old row afterwards is caught
// even though the forger recomputes the unkeyed part.
func TestAuditAdoptKeyKeepsExistingRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	fill(t, s, 4) // written by a release without the key
	if err := s.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	_ = s.SetAuditKey(auditKey("k"))
	did, err := s.AdoptAuditKey(ctx)
	if err != nil || !did {
		t.Fatalf("adopt: %v %v", did, err)
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatalf("old rows no longer verify: %v", err)
	}
	if again, err := s.AdoptAuditKey(ctx); err != nil || again {
		t.Errorf("second adopt: %v %v", again, err)
	}
	fill(t, s, 2)
	es := mustList(t, s)
	// newest first: 2 new keyed rows, the anchor, then the 4 old unkeyed rows
	if len(es) != 7 || !es[0].Keyed || !es[1].Keyed || es[2].Action != "audit_key_enabled" || !es[2].Keyed || es[3].Keyed || es[6].Keyed {
		t.Fatalf("unexpected rows: %+v", es)
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatal(err)
	}

	// Edit an old, unkeyed row and recompute everything that is unkeyed.
	rewriteFrom(t, s, 2, false)
	if err := s.Verify(ctx); err == nil {
		t.Fatal("rewritten history before the anchor accepted")
	}
}

func TestAuditAdoptKeyRefusesBrokenChain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	fill(t, s, 4)
	dropAuditTriggers(t, s)
	if _, err := s.db.Exec(`UPDATE audit_log SET actor='evil' WHERE id=2`); err != nil {
		t.Fatal(err)
	}
	_ = s.SetAuditKey(auditKey("k"))
	if did, err := s.AdoptAuditKey(ctx); err == nil || did {
		t.Fatalf("broken chain was anchored: %v %v", did, err)
	}
	if n := len(mustList(t, s)); n != 4 {
		t.Errorf("rows: %d", n)
	}
	if err := s.Verify(ctx); err == nil {
		t.Error("broken chain verifies")
	}
}

// Migration 0012 on a database at 0011: rows written by the previous release
// stay valid, with and without a key.
func TestAuditKeyedMigrationOnPreviousSchema(t *testing.T) {
	t.Parallel()
	path := oldSchema(t, "0011_ai_summary_hash.sql")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	prev := genesisHash
	for i := int64(1); i <= 3; i++ {
		e := AuditEntry{ID: i, TS: "2026-11-01T00:00:00Z", Actor: "u", Action: "a", Target: "t", Params: "p", PrevHash: prev}
		e.Hash = computeHash(e)
		if _, err := db.Exec(`INSERT INTO audit_log(id,ts,actor,action,target,params,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?)`,
			e.ID, e.TS, e.Actor, e.Action, e.Target, e.Params, e.PrevHash, e.Hash); err != nil {
			t.Fatal(err)
		}
		prev = e.Hash
	}
	_ = db.Close()

	ctx := context.Background()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("upgrade from 0011: %v", err)
	}
	defer s.Close()
	if err := s.Verify(ctx); err != nil {
		t.Fatalf("old unkeyed rows must keep verifying: %v", err)
	}
	for _, e := range mustList(t, s) {
		if e.Keyed {
			t.Errorf("old row %d marked keyed", e.ID)
		}
	}
	if err := s.Audit(ctx, "u", "new", "t", ""); err != nil { // still works unkeyed
		t.Fatal(err)
	}
	_ = s.SetAuditKey(auditKey("k"))
	if _, err := s.AdoptAuditKey(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(ctx); err != nil {
		t.Fatal(err)
	}
}
