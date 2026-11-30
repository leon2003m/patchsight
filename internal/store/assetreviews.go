package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Review verdicts of an external asset (docs/EXTERNAL-ASSETS.md). not_affected
// and mitigated silence one CVE until the feed entry changes; affected stays an
// alert (it only says a human saw it); ack is the asset-level review that
// resets the review timer.
const (
	ReviewNotAffected = "not_affected"
	ReviewMitigated   = "mitigated"
	ReviewAffected    = "affected"
	ReviewAck         = "ack"
)

// ReviewVerdicts are the verdicts a per-CVE review may carry.
var ReviewVerdicts = []string{ReviewNotAffected, ReviewMitigated, ReviewAffected}

// MaxReviewNote is the longest accepted review note, in characters.
const MaxReviewNote = 2000

// DefaultAssetReviewDays is used for an asset row without a review interval.
const DefaultAssetReviewDays = 90

// ErrAssetNotVisible is returned by an asset write that names an asset that
// does not exist or is outside the scope (the two look the same).
var ErrAssetNotVisible = errors.New("asset is not in the caller's scope")

// AssetReview is one row of the append-only review log. VulnID "" is the
// asset-level review.
type AssetReview struct {
	ID                  int64
	AssetID, VulnID     string
	Verdict, Note, User string
	FeedHash, At        string
}

// AssetReviewInput is what an admin submits. VulnID "" is the asset-level ack
// (verdict ack); a CVE needs one of ReviewVerdicts. The note is required.
type AssetReviewInput struct {
	AssetID, VulnID string
	Verdict, Note   string
}

// CombineFeedHash hashes the per-source feed hashes of the findings of one CVE
// on one asset (the rows must be in source order) into the one hash a review
// stores.
func CombineFeedHash(fs []AssetFinding) string {
	h := sha256.New()
	for _, f := range fs {
		fmt.Fprintf(h, "%d:%s|%d:%s\n", len(f.Source), f.Source, len(f.FeedHash), f.FeedHash)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// assetScopeSQL is the SQL condition "this tenant id is in scope" for the
// column col, with the scope bound as numbered parameter n.
func assetScopeSQL(col, n string) string {
	return `(` + n + `='` + allJSON + `' OR ` + col + ` IN (SELECT value FROM json_each(` + n + `)))`
}

// GetAssetScoped returns one asset in scope (ok=false: no such asset or not
// visible).
func (s *Store) GetAssetScoped(ctx context.Context, sc Scope, id string) (AssetRow, bool, error) {
	as, err := s.ListAssetsScoped(ctx, sc)
	if err != nil {
		return AssetRow{}, false, err
	}
	for _, a := range as {
		if a.ID == id {
			return a, true, nil
		}
	}
	return AssetRow{}, false, nil
}

// AssetReviewScoped appends a review and the audit entry in one transaction.
// The asset must be in sc (else ErrAssetNotVisible). A CVE review must name a
// current finding of the asset; its feed_hash is the hash of the entry as it is
// now. Invalid input is ErrInvalid.
func (s *Store) AssetReviewScoped(ctx context.Context, sc Scope, actor string, in AssetReviewInput) (AssetReview, error) {
	in.Note = strings.TrimSpace(in.Note)
	switch {
	case in.Note == "":
		return AssetReview{}, fmt.Errorf("%w: a note is required", ErrInvalid)
	case utf8.RuneCountInString(in.Note) > MaxReviewNote:
		return AssetReview{}, fmt.Errorf("%w: the note is longer than %d characters", ErrInvalid, MaxReviewNote)
	case in.VulnID == "" && in.Verdict != ReviewAck:
		return AssetReview{}, fmt.Errorf("%w: the asset review is an acknowledgement", ErrInvalid)
	case in.VulnID != "" && !slices.Contains(ReviewVerdicts, in.Verdict):
		return AssetReview{}, fmt.Errorf("%w: unknown verdict", ErrInvalid)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AssetReview{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var tenant string
	err = tx.QueryRowContext(ctx, `SELECT tenant_id FROM assets WHERE id=?1 AND `+assetScopeSQL("tenant_id", "?2"), in.AssetID, sc.json()).Scan(&tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return AssetReview{}, ErrAssetNotVisible
	}
	if err != nil {
		return AssetReview{}, err
	}
	hash := ""
	if in.VulnID != "" {
		fs, err := queryAllTx(ctx, tx, `SELECT source, feed_hash FROM asset_findings WHERE asset_id=?1 AND vuln_id=?2 ORDER BY source`,
			func(r *sql.Rows, f *AssetFinding) error { return r.Scan(&f.Source, &f.FeedHash) }, in.AssetID, in.VulnID)
		if err != nil {
			return AssetReview{}, err
		}
		if len(fs) == 0 {
			return AssetReview{}, fmt.Errorf("%w: %s is not a current finding of this asset", ErrInvalid, in.VulnID)
		}
		hash = CombineFeedHash(fs)
	}
	r := AssetReview{AssetID: in.AssetID, VulnID: in.VulnID, Verdict: in.Verdict, Note: in.Note, User: actor, FeedHash: hash, At: s.ts()}
	res, err := tx.ExecContext(ctx, `INSERT INTO asset_reviews(asset_id,vuln_id,verdict,note,user,feed_hash,at) VALUES(?1,?2,?3,?4,?5,?6,?7)`,
		r.AssetID, r.VulnID, r.Verdict, r.Note, r.User, r.FeedHash, r.At)
	if err != nil {
		return AssetReview{}, err
	}
	r.ID, _ = res.LastInsertId()
	// The target is "asset:<id>" so it can never be mistaken for a host name
	// (the host tenant tag of the audit log keys on host names); the tenant is
	// part of the entry itself.
	params := "verdict=" + r.Verdict
	if r.VulnID != "" {
		params += " vuln=" + r.VulnID
	}
	params += " tenant=" + tenant
	if err := s.appendAuditTx(ctx, tx, actor, "asset_review", "asset:"+r.AssetID, params); err != nil {
		return AssetReview{}, err
	}
	return r, tx.Commit()
}

// queryAllTx is queryAll inside a transaction.
func queryAllTx[T any](ctx context.Context, tx *sql.Tx, q string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

const reviewCols = `r.id, r.asset_id, r.vuln_id, r.verdict, r.note, r.user, r.feed_hash, r.at`

func scanReview(r *sql.Rows, v *AssetReview) error {
	return r.Scan(&v.ID, &v.AssetID, &v.VulnID, &v.Verdict, &v.Note, &v.User, &v.FeedHash, &v.At)
}

// LatestAssetReviewsScoped returns the newest review per (asset, CVE) of the
// assets in sc; the asset-level one has an empty VulnID.
func (s *Store) LatestAssetReviewsScoped(ctx context.Context, sc Scope) ([]AssetReview, error) {
	return queryAll(ctx, s.db, `
SELECT `+reviewCols+` FROM asset_reviews r JOIN assets a ON a.id=r.asset_id
WHERE `+assetScopeSQL("a.tenant_id", "?1")+`
  AND r.id IN (SELECT MAX(id) FROM asset_reviews GROUP BY asset_id, vuln_id)
ORDER BY r.asset_id, r.vuln_id`, scanReview, sc.json())
}

// AssetReviewHistoryScoped returns the newest limit reviews of one asset in
// sc, newest first (empty for an asset outside the scope).
func (s *Store) AssetReviewHistoryScoped(ctx context.Context, sc Scope, assetID string, limit int) ([]AssetReview, error) {
	return queryAll(ctx, s.db, `
SELECT `+reviewCols+` FROM asset_reviews r JOIN assets a ON a.id=r.asset_id
WHERE r.asset_id=?2 AND `+assetScopeSQL("a.tenant_id", "?1")+`
ORDER BY r.id DESC LIMIT ?3`, scanReview, sc.json(), assetID, limit)
}

// --- chat events ---

// AssetEvent is a chat event of an external asset: a new affected or assess
// finding ("finding") or a review that fell due ("review_due").
type AssetEvent struct {
	EventID                 int64
	TS, Kind                string
	AssetID, TenantID       string
	VulnID, Source          string
	State, Severity, Reason string
	KEV                     bool
}

// assetEventKeep is how long queued events are kept before they are dropped.
const assetEventKeep = 7 * 24 * time.Hour

// queueFindingEvent queues one event the first time an asset-CVE pair is seen
// as affected or assess (asset_notified makes it once per pair, however often
// the finding is rewritten or changes source).
func queueFindingEvent(ctx context.Context, tx *sql.Tx, assetID string, f AssetFinding, now string) error {
	if f.State != AssetAffected && f.State != AssetAssess {
		return nil
	}
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO asset_notified(asset_id, vuln_id, mark) VALUES(?1,?2,'')`, assetID, f.VulnID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO asset_events(ts,kind,asset_id,tenant_id,vuln_id,source,state,severity,kev,reason)
SELECT ?3,'finding',?1,tenant_id,?2,?4,?5,?6,?7,?8 FROM assets WHERE id=?1`,
		assetID, f.VulnID, now, f.Source, f.State, f.Severity, f.KEV, f.Reason)
	return err
}

// ReviewDue reports whether an asset's last asset-level review (RFC3339, ""
// = never) is older than days (0 = the default) at now.
func ReviewDue(last string, days int, now time.Time) bool {
	if last == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		return true
	}
	if days <= 0 {
		days = DefaultAssetReviewDays
	}
	return now.Sub(t) > time.Duration(days)*24*time.Hour
}

// QueueReviewDue queues one event for every asset whose last asset-level review
// is older than its review_days (or that never had one) and that was not
// announced for that review yet. It also drops old events. It returns how many
// it queued.
func (s *Store) QueueReviewDue(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	type due struct {
		id, tenant, last string
		days             int
	}
	as, err := queryAllTx(ctx, tx, `
SELECT a.id, a.tenant_id, a.review_days, COALESCE((SELECT MAX(r.at) FROM asset_reviews r WHERE r.asset_id=a.id AND r.vuln_id=''), '')
FROM assets a ORDER BY a.id`,
		func(r *sql.Rows, d *due) error { return r.Scan(&d.id, &d.tenant, &d.days, &d.last) })
	if err != nil {
		return 0, err
	}
	now := s.now().UTC()
	n := 0
	for _, a := range as {
		if !ReviewDue(a.last, a.days, now) {
			continue
		}
		var mark string
		err := tx.QueryRowContext(ctx, `SELECT mark FROM asset_notified WHERE asset_id=?1 AND vuln_id=''`, a.id).Scan(&mark)
		if err == nil && mark == a.last {
			continue // announced for this review already
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO asset_notified(asset_id,vuln_id,mark) VALUES(?1,'',?2)
ON CONFLICT(asset_id,vuln_id) DO UPDATE SET mark=excluded.mark`, a.id, a.last); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO asset_events(ts,kind,asset_id,tenant_id,reason) VALUES(?1,'review_due',?2,?3,?4)`,
			now.Format(time.RFC3339Nano), a.id, a.tenant, a.last); err != nil {
			return 0, err
		}
		n++
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM asset_events WHERE ts<?`, now.Add(-assetEventKeep).Format(time.RFC3339Nano)); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// AssetEventsAfter returns up to limit events with id > after, oldest first.
func (s *Store) AssetEventsAfter(ctx context.Context, after int64, limit int) ([]AssetEvent, error) {
	return queryAll(ctx, s.db, `SELECT id,ts,kind,asset_id,tenant_id,vuln_id,source,state,severity,kev,reason FROM asset_events WHERE id>? ORDER BY id LIMIT ?`,
		func(r *sql.Rows, e *AssetEvent) error {
			return r.Scan(&e.EventID, &e.TS, &e.Kind, &e.AssetID, &e.TenantID, &e.VulnID, &e.Source, &e.State, &e.Severity, &e.KEV, &e.Reason)
		}, after, limit)
}

// AssetCursor returns the last asset event id handed to target. A target seen
// for the first time starts at the current maximum, so existing history is not
// announced (like NotifyCursor).
func (s *Store) AssetCursor(ctx context.Context, target string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	err = tx.QueryRowContext(ctx, `SELECT event_id FROM asset_cursor WHERE target=?`, target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		if err = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id),0) FROM asset_events`).Scan(&id); err != nil {
			return 0, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO asset_cursor(target,event_id,updated_at) VALUES (?,?,?)`, target, id, s.ts())
	}
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// AdvanceAssetCursor moves the cursor of target forward; never backwards.
func (s *Store) AdvanceAssetCursor(ctx context.Context, target string, eventID int64) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO asset_cursor(target,event_id,updated_at) VALUES (?1,?2,?3)
		 ON CONFLICT(target) DO UPDATE SET event_id=excluded.event_id, updated_at=excluded.updated_at
		 WHERE excluded.event_id > asset_cursor.event_id`, target, eventID, s.ts())
	return err
}
