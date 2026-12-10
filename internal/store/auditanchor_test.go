package store

import (
	"context"
	"errors"
	"testing"
)

// Path A (no restart): a forger replaced the whole history with an unkeyed
// chain and the running process appended a keyed row after it. That must not
// verify, and the store must not append such a row any more.
func TestAuditForgedUnkeyedPrefixBeforeKeyedRowFails(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	_ = s.SetAuditKey(auditKey("k"))
	fill(t, s, 4)
	rewriteFrom(t, s, 1, false) // forged unkeyed history
	if err := s.Audit(ctx, "u", "next", "t", ""); !errors.Is(err, ErrAuditKeyNotAnchored) {
		t.Fatalf("keyed row appended after an unkeyed tail: %v", err)
	}
	// What an older release would have done: append a keyed row anyway.
	last := mustList(t, s)[0]
	e := AuditEntry{ID: last.ID + 1, TS: "2026-11-22T00:00:00Z", Actor: "u", Action: "next", Target: "t", PrevHash: last.Hash, Keyed: true}
	e.Hash = computeMAC(s.auditKey, e)
	if _, err := s.db.Exec(`INSERT INTO audit_log(id,ts,actor,action,target,params,prev_hash,hash,keyed) VALUES (?,?,?,?,?,?,?,?,?)`,
		e.ID, e.TS, e.Actor, e.Action, e.Target, e.Params, e.PrevHash, e.Hash, e.Keyed); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(ctx); err == nil {
		t.Fatal("unkeyed prefix followed by a non-anchor keyed row verifies")
	}
}

// Path B (restart first): with a key configured and no keyed row left in a
// non-empty chain, Verify fails, and nothing adopts the key on its own.
func TestAuditForgedUnkeyedChainNotAutoAdopted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	_ = s.SetAuditKey(auditKey("k"))
	fill(t, s, 4)
	rewriteFrom(t, s, 1, false)
	if err := s.Verify(ctx); err == nil {
		t.Fatal("forged unkeyed chain verifies with a key configured")
	}
	if err := s.Audit(ctx, "u", "x", "t", ""); err == nil {
		t.Fatal("audit write accepted on an unanchored chain")
	}
}

// First keying stays possible: unkeyed history, key configured, explicit adopt.
func TestAuditFirstKeyingNeedsExplicitAdopt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := open(t)
	fill(t, s, 3)
	_ = s.SetAuditKey(auditKey("k"))
	if err := s.Verify(ctx); err == nil {
		t.Fatal("key configured but not adopted must not verify")
	}
	if did, err := s.AdoptAuditKey(ctx); err != nil || !did {
		t.Fatalf("adopt: %v %v", did, err)
	}
	fill(t, s, 2)
	if err := s.Verify(ctx); err != nil {
		t.Fatalf("legitimate first keying does not verify: %v", err)
	}
	// A fresh database needs no adoption at all.
	f := open(t)
	_ = f.SetAuditKey(auditKey("k"))
	fill(t, f, 3)
	if err := f.Verify(ctx); err != nil {
		t.Fatalf("fresh keyed install: %v", err)
	}
}
