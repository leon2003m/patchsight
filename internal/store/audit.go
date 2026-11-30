package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"patchsight/internal/secret"
)

// MinAuditKeyBytes is the shortest accepted audit key.
const MinAuditKeyBytes = 32

// ErrAuditKeyMissing is returned when the audit chain contains keyed rows but
// no key is configured: a keyed chain cannot be continued or verified without
// its key.
var ErrAuditKeyMissing = errors.New("audit log has keyed rows but no audit key is configured (audit_key_file)")

// macDomain separates the audit MAC from every other use of HMAC-SHA256. It keeps the old product
// name on purpose (legacy name, never change): the string is part of every stored audit chain, and
// a different value would make existing databases fail verification.
const macDomain = "patchwarden-audit-hmac-sha256-v1\x00"

// genesisHash is the prev_hash of the first audit row.
const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry is one audit log row.
type AuditEntry struct {
	ID       int64
	TS       string
	Actor    string
	Action   string
	Target   string
	Params   string
	PrevHash string
	Hash     string
	// Keyed: Hash is HMAC-SHA256 under the audit key instead of plain SHA-256
	// (rows written before the key was configured are unkeyed).
	Keyed bool
}

// canonical encodes the row unambiguously: every field is length-prefixed, so
// no field value can mimic a field boundary.
func canonical(e AuditEntry) []byte {
	var b []byte
	for _, f := range []string{strconv.FormatInt(e.ID, 10), e.TS, e.Actor, e.Action, e.Target, e.Params} {
		b = strconv.AppendInt(b, int64(len(f)), 10)
		b = append(b, ':')
		b = append(b, f...)
	}
	return b
}

// computeHash returns hex(sha256(prevHash || canonical row)).
func computeHash(e AuditEntry) string {
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(canonical(e))
	return hex.EncodeToString(h.Sum(nil))
}

// computeMAC returns hex(HMAC-SHA256(key, domain || prevHash || canonical row)).
func computeMAC(key []byte, e AuditEntry) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(macDomain))
	m.Write([]byte(e.PrevHash))
	m.Write(canonical(e))
	return hex.EncodeToString(m.Sum(nil))
}

// SetAuditKey makes every new audit row keyed: its hash becomes an HMAC-SHA256
// under key, so a database writer without the key can no longer rewrite
// history and recompute the chain. Call it once at startup, before the first
// Audit. Without a key the chain stays a plain SHA-256 chain that only detects
// edits that do not recompute it (see Verify).
func (s *Store) SetAuditKey(key secret.Secret) error {
	if len(key.Reveal()) < MinAuditKeyBytes {
		return fmt.Errorf("audit key must be at least %d bytes", MinAuditKeyBytes)
	}
	s.auditKey = []byte(key.Reveal())
	if s.reader != nil {
		s.reader.auditKey = s.auditKey
	}
	return nil
}

// ErrAuditKeyNotAnchored is returned when an audit key is configured but the
// chain still ends in unkeyed rows: the operator has to adopt the key
// explicitly (AdoptAuditKey, the -adopt-audit-key flag).
var ErrAuditKeyNotAnchored = errors.New("audit key is configured but the audit chain is not anchored to it (start once with -adopt-audit-key)")

const (
	auditAnchorActor  = "system"
	auditAnchorAction = "audit_key_enabled"
)

func isAuditAnchor(actor, action string) bool {
	return actor == auditAnchorActor && action == auditAnchorAction
}

// SetAuditVerified records the result of the startup chain check (Verify, and
// AdoptAuditKey when the operator asked for it); nil = ok. The status API and
// the UI report it. The zero value (nothing recorded) counts as ok.
func (s *Store) SetAuditVerified(err error) {
	if s.auditFailed != nil {
		s.auditFailed.Store(err != nil)
	}
}

// AuditVerifiedOK reports whether the last recorded chain check passed.
func (s *Store) AuditVerifiedOK() bool { return s.auditFailed == nil || !s.auditFailed.Load() }

// AuditKeyed reports whether an audit key is configured.
func (s *Store) AuditKeyed() bool { return len(s.auditKey) > 0 }

// AdoptAuditKey anchors a newly configured key: if the chain has no keyed row
// yet, it verifies the existing unkeyed rows and appends a first keyed row.
// From then on that row's MAC covers (through the prev_hash link) every older
// row, so none of them can be rewritten without the key. It reports whether
// it appended the row. A chain that does not verify is not anchored (the
// error says why), so a forgery is never blessed with the key.
func (s *Store) AdoptAuditKey(ctx context.Context) (bool, error) {
	if !s.AuditKeyed() {
		return false, nil
	}
	var keyed int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE keyed=1`).Scan(&keyed); err != nil {
		return false, err
	}
	if keyed > 0 {
		return false, nil
	}
	saved := s.auditKey
	s.auditKey = nil // verify the existing rows as the unkeyed chain they are
	err := s.Verify(ctx)
	s.auditKey = saved
	if err != nil {
		return false, fmt.Errorf("not anchoring the audit key on a chain that does not verify: %w", err)
	}
	if err := s.Audit(ctx, auditAnchorActor, auditAnchorAction, "audit_log",
		"first keyed row: rows before it are covered by it from now on"); err != nil {
		return false, err
	}
	return true, nil
}

// Audit appends an entry to the audit log.
func (s *Store) Audit(ctx context.Context, actor, action, target, params string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.appendAuditTx(ctx, tx, actor, action, target, params); err != nil {
		return err
	}
	return tx.Commit()
}

// auditTenantTag returns params plus " tenant=<id>" (" tenant=none" for a host
// with no tenant) when target is a host in the inventory, so the entry records
// whose host was acted on. The tag is part of params and therefore of the
// entry's hash. Other targets (audit_log, ...) are left alone.
func auditTenantTag(ctx context.Context, tx *sql.Tx, target, params string) (string, error) {
	var t sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM hosts WHERE name=?`, target).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return params, nil
	}
	if err != nil {
		return "", err
	}
	tag := "tenant=none"
	if t.Valid && t.String != "" {
		tag = "tenant=" + t.String
	}
	if params == "" {
		return tag, nil
	}
	return params + " " + tag, nil
}

func (s *Store) appendAuditTx(ctx context.Context, tx *sql.Tx, actor, action, target, params string) error {
	params, err := auditTenantTag(ctx, tx, target, params)
	if err != nil {
		return err
	}
	e := AuditEntry{TS: s.ts(), Actor: actor, Action: action, Target: target, Params: params, PrevHash: genesisHash}
	var lastID int64
	var lastHash string
	var lastKeyed bool
	err = tx.QueryRowContext(ctx, `SELECT id, hash, keyed FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&lastID, &lastHash, &lastKeyed)
	switch err {
	case nil:
		e.PrevHash = lastHash
	case sql.ErrNoRows:
	default:
		return err
	}
	if lastKeyed && !s.AuditKeyed() {
		// An unkeyed row after keyed ones would break the chain for good.
		return ErrAuditKeyMissing
	}
	if s.AuditKeyed() && err == nil && !lastKeyed && !isAuditAnchor(actor, action) {
		// A keyed row may follow an unkeyed tail only as the explicit anchor
		// (AdoptAuditKey); otherwise a forged unkeyed history could be extended.
		return ErrAuditKeyNotAnchored
	}
	e.ID = lastID + 1
	e.Keyed = s.AuditKeyed()
	if e.Keyed {
		e.Hash = computeMAC(s.auditKey, e)
	} else {
		e.Hash = computeHash(e)
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO audit_log(id,ts,actor,action,target,params,prev_hash,hash,keyed) VALUES (?,?,?,?,?,?,?,?,?)`,
		e.ID, e.TS, e.Actor, e.Action, e.Target, e.Params, e.PrevHash, e.Hash, e.Keyed)
	return err
}

// AuditList returns the newest entries first.
func (s *Store) AuditList(ctx context.Context, limit int) ([]AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,ts,actor,action,target,params,prev_hash,hash,keyed FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Params, &e.PrevHash, &e.Hash, &e.Keyed); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Verify walks the whole chain and returns an error describing the first
// inconsistency: a gap in ids (deleted row), a broken prev_hash link, or a
// row whose content does not match its hash.
//
// Without an audit key (SetAuditKey) the hash is a plain SHA-256 that anyone
// who can write the database can recompute, so Verify only detects edits that
// did not recompute the chain. With a key, keyed rows verify only with that
// key: rewriting a keyed row, or any older row (the first keyed row links to
// it), needs the key. The unkeyed rows must come first and the keyed rows
// after them without a gap, and the first keyed row after unkeyed ones must be
// the system/audit_key_enabled anchor written by AdoptAuditKey; keyed rows without a key, a different key, or a key
// configured on a chain without any keyed row all fail, so a key change is
// never silent. Neither mode detects removal of the newest rows or replacement
// of the whole file; that is what an external copy (Graylog) is for.
func (s *Store) Verify(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,ts,actor,action,target,params,prev_hash,hash,keyed FROM audit_log ORDER BY id ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()
	prev := genesisHash
	var expectID int64 = 1
	seenKeyed := false
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Target, &e.Params, &e.PrevHash, &e.Hash, &e.Keyed); err != nil {
			return err
		}
		if e.ID != expectID {
			return fmt.Errorf("audit log: expected id %d, found %d (row deleted?)", expectID, e.ID)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("audit log: row %d: broken chain link", e.ID)
		}
		switch {
		case e.Keyed && !s.AuditKeyed():
			return fmt.Errorf("audit log: row %d: %w", e.ID, ErrAuditKeyMissing)
		case e.Keyed:
			if !seenKeyed && e.ID > 1 && !isAuditAnchor(e.Actor, e.Action) {
				// The unkeyed-to-keyed transition is only valid at the anchor row.
				return fmt.Errorf("audit log: row %d: first keyed row after unkeyed rows is not an audit_key_enabled anchor (history replaced?)", e.ID)
			}
			seenKeyed = true
			if !hmac.Equal([]byte(computeMAC(s.auditKey, e)), []byte(e.Hash)) {
				return fmt.Errorf("audit log: row %d: MAC does not verify with the configured key (key changed, or row tampered)", e.ID)
			}
		case seenKeyed:
			return fmt.Errorf("audit log: row %d: unkeyed row after keyed rows (downgrade)", e.ID)
		default:
			if computeHash(e) != e.Hash {
				return fmt.Errorf("audit log: row %d: content does not match hash", e.ID)
			}
		}
		prev = e.Hash
		expectID++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if s.AuditKeyed() && expectID > 1 && !seenKeyed {
		return errors.New("audit log: a key is configured but no row is keyed (not anchored yet, or downgraded)")
	}
	return nil
}
