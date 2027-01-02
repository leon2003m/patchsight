package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Release notes analysis (see migration 0181). The rows are display data for the update notices.
const (
	NotesPending = "pending"
	NotesDone    = "done"
	NotesNone    = "none"
)

// NoteEvidence is the evidence of one flag of a release.
type NoteEvidence struct {
	Flag       string   `json:"flag"`
	Quotes     []string `json:"quotes"`
	Unverified bool     `json:"unverified,omitempty"`
}

// ReleaseNote is the analysis state of one release. Flags are only meaningful in state NotesDone.
type ReleaseNote struct {
	Repo, Version, Hash, State          string
	Security, Feature, Bugfix, Breaking bool
	Summary                             string
	Evidence                            []NoteEvidence
	Model, AnalyzedAt                   string
	// Truncated: the notes were longer than the analysis reads, so the flags do not cover the whole release.
	Truncated bool
	// Tried is true for a queued release whose analysis already failed once (not a budget deferral).
	Tried bool
}

// NoteInput is the release notes text of one release as the release source gave it ("" = no notes).
type NoteInput struct {
	Version, Notes string
	Truncated      bool // Notes is only the first part of the release notes
}

// NotesHash is the hash that decides whether a release must be analysed again.
func NotesHash(notes string) string {
	h := sha256.Sum256([]byte(notes))
	return hex.EncodeToString(h[:])
}

// SyncReleaseNotes records the notes of the releases of repo. A release that is new, or whose notes changed,
// is queued (state pending); a release without notes gets state none; a release with the same hash keeps its
// result, so nothing is analysed twice. It returns how many releases it queued for analysis. Notes must be cleaned and capped by the caller.
func (s *Store) SyncReleaseNotes(ctx context.Context, repo string, in []NoteInput) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	queued := 0
	defer func() { _ = tx.Rollback() }()
	for _, n := range in {
		hash := NotesHash(n.Notes)
		var old string
		err := tx.QueryRowContext(ctx, `SELECT notes_hash FROM release_notes WHERE repo=? AND version=?`, repo, n.Version).Scan(&old)
		if err == nil && old == hash {
			continue
		}
		if err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		state := NotesPending
		if n.Notes == "" {
			state = NotesNone
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO release_notes(repo,version,notes_hash,state,notes,truncated) VALUES (?,?,?,?,?,?)
ON CONFLICT(repo,version) DO UPDATE SET notes_hash=excluded.notes_hash, state=excluded.state, notes=excluded.notes, truncated=excluded.truncated,
 security=0, feature=0, bugfix=0, breaking=0, summary='', evidence='[]', model='', analyzed_at='', last_try=''`,
			repo, n.Version, hash, state, n.Notes, b2i(n.Truncated)); err != nil {
			return 0, err
		}
		if state == NotesPending {
			queued++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return queued, nil
}

// PendingNotes is one queued release.
type PendingNotes struct{ Repo, Version, Hash, Notes string }

// PendingReleaseNotes returns up to limit queued releases that were not tried since retryAfter.
func (s *Store) PendingReleaseNotes(ctx context.Context, limit int, retryAfter time.Time) ([]PendingNotes, error) {
	return queryAll(ctx, s.db, `SELECT repo,version,notes_hash,notes FROM release_notes WHERE state=? AND (last_try='' OR last_try<?) ORDER BY last_try,repo,version DESC LIMIT ?`,
		func(r *sql.Rows, p *PendingNotes) error { return r.Scan(&p.Repo, &p.Version, &p.Hash, &p.Notes) },
		NotesPending, retryAfter.UTC().Format(time.RFC3339Nano), limit)
}

// MarkNotesTry records a failed or deferred try of a queued release.
func (s *Store) MarkNotesTry(ctx context.Context, repo, version, hash string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE release_notes SET last_try=? WHERE repo=? AND version=? AND notes_hash=? AND state=?`,
		at.UTC().Format(time.RFC3339Nano), repo, version, hash, NotesPending)
	return err
}

// SaveNotesAnalysis stores the result for the notes with this hash. It does nothing when the notes changed
// meanwhile (the new notes are queued under another hash).
func (s *Store) SaveNotesAnalysis(ctx context.Context, repo, version, hash string, n ReleaseNote, at time.Time) error {
	ev, err := json.Marshal(append([]NoteEvidence{}, n.Evidence...))
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE release_notes SET state=?, notes='', security=?, feature=?, bugfix=?, breaking=?, summary=?, evidence=?, model=?, analyzed_at=?
WHERE repo=? AND version=? AND notes_hash=?`,
		NotesDone, b2i(n.Security), b2i(n.Feature), b2i(n.Bugfix), b2i(n.Breaking), n.Summary, string(ev), n.Model,
		at.UTC().Format(time.RFC3339Nano), repo, version, hash)
	return err
}

// relNoteRow is one release_notes row as stored: the flags are integers and the evidence is JSON text.
type relNoteRow struct {
	ReleaseNote
	sec, feat, bug, brk int
	cut                 int
	ev, try             string
}

func scanRelNote(r *sql.Rows, x *relNoteRow) error {
	return r.Scan(&x.Repo, &x.Version, &x.Hash, &x.State, &x.sec, &x.feat, &x.bug, &x.brk, &x.Summary, &x.ev, &x.Model, &x.AnalyzedAt, &x.try, &x.cut)
}

// ReleaseNotes returns the analysis state of the releases, per repository.
func (s *Store) ReleaseNotes(ctx context.Context) (map[string][]ReleaseNote, error) {
	rows, err := queryAll(ctx, s.db, `SELECT repo,version,notes_hash,state,security,feature,bugfix,breaking,summary,evidence,model,analyzed_at,last_try,truncated FROM release_notes ORDER BY repo,version`,
		scanRelNote)
	if err != nil {
		return nil, err
	}
	out := map[string][]ReleaseNote{}
	for _, r := range rows {
		n := r.ReleaseNote
		n.Tried = r.try != ""
		n.Truncated = r.cut != 0
		n.Security, n.Feature, n.Bugfix, n.Breaking = r.sec != 0, r.feat != 0, r.bug != 0, r.brk != 0
		_ = json.Unmarshal([]byte(r.ev), &n.Evidence) // bad JSON = no evidence; the flags stay
		out[n.Repo] = append(out[n.Repo], n)
	}
	return out, nil
}
