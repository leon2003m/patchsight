package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"patchsight/internal/inventory"
)

// histImageScanInput is the "new" side of an image scan for the history hook.
type histImageScanInput struct {
	Digest string
	// DigestID is the hist_digests id (always set: the upkeep runs before the hook).
	DigestID int64
	// FirstScan: the first successful scan of this digest (image_transitions
	// are computed then).
	FirstScan bool
	// At is the scan time (unix seconds).
	At       int64
	Ref      string
	Source   string
	Rejected int
	Findings []Finding
	Limits   []string
}

// Kinds of digest_gaps.kind.
const (
	digestGapFailed = "failed"
	digestGapLimits = "limits"
)

// imageOpenSQL opens a life for every stored finding key of a digest that has no
// open life (backfill). The findings are grouped to the grain of an image life
// (digest, vuln_id, pkg); the representative row has the worst severity. The scan
// hook has the findings in memory and does not read the table this way.
const imageOpenSQL = `INSERT INTO image_life(digest_id, vuln_id, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at, opened_at, initial)
 SELECT ?1, c.vuln_id, c.pkg, c.installed, c.sevrank, c.tier_rank, ?2, c.fixed_version, CASE WHEN c.fixed_version <> '' THEN ?2 END, ?2, ?3
 FROM (SELECT vuln_id, pkg, installed, MIN(sevrank) AS sevrank, tier_rank, fixed_version
       FROM image_findings WHERE digest = ?4 GROUP BY vuln_id, pkg) c
 WHERE NOT EXISTS (SELECT 1 FROM image_life l WHERE l.digest_id = ?1 AND l.vuln_id = c.vuln_id AND l.pkg = c.pkg AND l.closed_at IS NULL)`

// imgGroup is one finding group of a digest as the lifecycle sees it: the grain
// of image_life, and the representative row (worst severity, then the smaller
// installed version).
type imgGroup struct {
	vuln, pkg, installed string
	sev, tier            int
	fixed                string
	waiting              bool // the fix waits for upstream: no SLA clock, and the clock starts anew later
}

type imgKey struct{ vuln, pkg string }

// histImageGroups groups the findings of a scan like they are stored: a repeated
// (vuln, pkg, installed) keeps its first row, then the rows of one (vuln, pkg)
// collapse to the worst one. Sorted by key (insert order of the indexes).
func histImageGroups(fs []Finding) []imgGroup {
	type full struct{ vuln, pkg, installed string }
	seen := make(map[full]bool, len(fs))
	idx := make(map[imgKey]int, len(fs))
	out := make([]imgGroup, 0, len(fs))
	for i := range fs {
		f := &fs[i]
		k := full{f.VulnID, f.Pkg, f.Installed}
		if seen[k] {
			continue
		}
		seen[k] = true
		sr := histSevRank(f.Severity)
		g := imgGroup{f.VulnID, f.Pkg, f.Installed, sr, TierRank(PriorityFix(f.Severity, f.AttackVector, f.PrivRequired, f.Impact, f.FixedVersion != "", f.KEV)), f.FixedVersion, f.WaitingFix != ""}
		j, ok := idx[imgKey{f.VulnID, f.Pkg}]
		switch {
		case !ok:
			idx[imgKey{f.VulnID, f.Pkg}] = len(out)
			out = append(out, g)
		case sr < out[j].sev || sr == out[j].sev && f.Installed < out[j].installed:
			out[j] = g
		}
	}
	slices.SortFunc(out, func(x, y imgGroup) int {
		return cmp.Or(cmp.Compare(x.vuln, y.vuln), cmp.Compare(x.pkg, y.pkg))
	})
	return out
}

// histImageHash is an order independent fingerprint of everything in a scan that
// decides the lives of the digest (raw fields, so no grouping is needed). The
// same hash means the same lives, which makes an unchanged rescan cost one pass
// over the findings and no row read or written.
func histImageHash(fs []Finding) string {
	var sum, mix uint64
	for i := range fs {
		f := &fs[i]
		h := uint64(14695981039346656037)
		for _, s := range [...]string{f.VulnID, f.Pkg, f.Installed, f.Severity, f.FixedVersion, f.AttackVector, f.PrivRequired, f.Impact} {
			for j := 0; j < len(s); j++ {
				h = (h ^ uint64(s[j])) * 1099511628211
			}
			h = (h ^ 0xff) * 1099511628211
		}
		sum += h
		h ^= h >> 31
		h *= 0x9e3779b97f4a7c15
		mix += h ^ (h >> 29)
	}
	return fmt.Sprintf("%d:%016x%016x", len(fs), sum, mix)
}

type imgLife struct {
	id        int64
	vuln, pkg string
	installed string
	sev, tier int
	tierAt    int64
	fixed     string
	fixAt     sql.NullInt64
}

// histOnImageScan is the history hook of SaveImageScanSource
// (docs/HISTORY-DESIGN.md 2.3): image lives per digest.
//
// Called exactly once, inside the transaction, after image_findings were
// written. The old side is the open image_life rows of the digest. Returns at
// once when history is disabled; an unchanged rescan writes no row (a hash of
// the findings, hist_digests.life_hash, says the lives already match), and no
// statement touches containers.
//
// A new key opens a life (initial=1 in the first successful scan of the digest),
// a changed severity, tier, fix or version updates the open life, a missing key
// closes it with reason db_change. Closes need proof: a scan with a limit
// opens and updates but closes nothing, and opens a scan gap until the next
// clean scan. The first scan of a digest also computes the image_transitions of
// its predecessors.
func (s *Store) histOnImageScan(ctx context.Context, tx *sql.Tx, in histImageScanInput) error {
	if !s.hist.Enabled {
		return nil
	}
	limited := len(in.Limits) > 0
	hash := histImageHash(in.Findings)
	var stored string
	if err := tx.QueryRowContext(ctx, `SELECT life_hash FROM hist_digests WHERE id = ?`, in.DigestID).Scan(&stored); err != nil {
		return err
	}
	insync := !limited && stored == hash
	if insync && len(in.Findings) > 0 { // a retention prune may have removed the lives
		var has int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM image_life WHERE digest_id = ? AND closed_at IS NULL)`, in.DigestID).Scan(&has); err != nil {
			return err
		}
		insync = has == 1
	}
	if !insync {
		if err := histSyncImageLives(ctx, tx, in, !limited); err != nil {
			return err
		}
		want := hash
		if limited { // the lives may hold keys the scan no longer shows: sync again next time
			want = ""
		}
		if want != stored {
			if _, err := tx.ExecContext(ctx, `UPDATE hist_digests SET life_hash = ? WHERE id = ?`, want, in.DigestID); err != nil {
				return err
			}
		}
	}
	if limited {
		return openDigestGap(ctx, tx, in.DigestID, in.At, digestGapLimits)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE digest_gaps SET until_at = MAX(?, from_at) WHERE digest_id = ? AND until_at IS NULL`, in.At, in.DigestID); err != nil {
		return err
	}
	if in.FirstScan {
		return histPredecessorTransitions(ctx, tx, in.DigestID, in.At)
	}
	return nil
}

// Multi-row insert of image_life: 7 values per row, well below the parameter limit.
const (
	imageLifeInsertHead = `INSERT INTO image_life(digest_id, vuln_id, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at, opened_at, initial) VALUES `
	imageLifeBatch      = 400
)

// histSyncImageLives diffs the groups of the scan against the open lives of the
// digest and writes only the differences. canClose: a missing key may be closed.
func histSyncImageLives(ctx context.Context, tx *sql.Tx, in histImageScanInput, canClose bool) error {
	if err := histMarkKEV(ctx, tx, in.Findings); err != nil {
		return err
	}
	cur := histImageGroups(in.Findings)
	rows, err := queryAllTx(ctx, tx, `SELECT id, vuln_id, pkg, installed, sevrank, tier_rank, tier_at, fixed_version, fix_at
 FROM image_life WHERE digest_id = ? AND closed_at IS NULL`, func(r *sql.Rows, l *imgLife) error {
		return r.Scan(&l.id, &l.vuln, &l.pkg, &l.installed, &l.sev, &l.tier, &l.tierAt, &l.fixed, &l.fixAt)
	}, in.DigestID)
	if err != nil {
		return err
	}
	old := make(map[imgKey]*imgLife, len(rows))
	for i := range rows {
		old[imgKey{rows[i].vuln, rows[i].pkg}] = &rows[i]
	}
	initial := 0
	if in.FirstScan {
		initial = 1
	}
	var fresh []imgGroup
	var upd *sql.Stmt
	defer func() {
		if upd != nil {
			_ = upd.Close()
		}
	}()
	for _, g := range cur {
		k := imgKey{g.vuln, g.pkg}
		o := old[k]
		if o == nil {
			fresh = append(fresh, g)
			continue
		}
		delete(old, k)
		fixAt := o.fixAt
		if !fixAt.Valid && g.fixed != "" {
			fixAt = sql.NullInt64{Int64: in.At, Valid: true}
		}
		if g.waiting {
			fixAt = sql.NullInt64{}
		}
		if g.installed == o.installed && g.sev == o.sev && g.tier == o.tier && g.fixed == o.fixed && fixAt == o.fixAt {
			continue
		}
		tierAt := o.tierAt
		if g.tier != o.tier {
			tierAt = in.At
		}
		if upd == nil {
			if upd, err = tx.PrepareContext(ctx, `UPDATE image_life SET installed=?, sevrank=?, tier_rank=?, tier_at=?, fixed_version=?, fix_at=? WHERE id=?`); err != nil {
				return err
			}
		}
		if _, err := upd.ExecContext(ctx, g.installed, g.sev, g.tier, tierAt, g.fixed, fixAt, o.id); err != nil {
			return err
		}
	}
	if canClose && len(old) > 0 {
		cl, err := tx.PrepareContext(ctx, `UPDATE image_life SET closed_at = MAX(?, opened_at), reason = 3 WHERE id = ?`)
		if err != nil {
			return err
		}
		defer func() { _ = cl.Close() }()
		for _, o := range old {
			if _, err := cl.ExecContext(ctx, in.At, o.id); err != nil {
				return err
			}
		}
	}
	return insertImageLives(ctx, tx, in.DigestID, fresh, in.At, initial)
}

// insertImageLives opens the lives of the groups with multi-row inserts.
func insertImageLives(ctx context.Context, tx *sql.Tx, digestID int64, fresh []imgGroup, at int64, initial int) error {
	if len(fresh) == 0 {
		return nil
	}
	mk := func(n int) string {
		var b strings.Builder
		b.WriteString(imageLifeInsertHead)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "(%d,?,?,?,?,?,%d,?,?,%d,%d)", digestID, at, at, initial)
		}
		return b.String()
	}
	var full *sql.Stmt
	defer func() {
		if full != nil {
			_ = full.Close()
		}
	}()
	args := make([]any, 0, imageLifeBatch*7)
	for len(fresh) > 0 {
		n := min(len(fresh), imageLifeBatch)
		args = args[:0]
		for _, g := range fresh[:n] {
			var fix any
			if g.fixed != "" {
				fix = at
			}
			args = append(args, g.vuln, g.pkg, g.installed, g.sev, g.tier, g.fixed, fix)
		}
		if n == imageLifeBatch {
			if full == nil {
				var err error
				if full, err = tx.PrepareContext(ctx, mk(n)); err != nil {
					return err
				}
			}
			if _, err := full.ExecContext(ctx, args...); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, mk(n), args...); err != nil {
			return err
		}
		fresh = fresh[n:]
	}
	return nil
}

// histOnImageScanFailure is the history hook of SaveImageScanFailure: it
// records a scan gap on the digest and closes nothing. Called exactly once,
// inside the failure transaction.
func (s *Store) histOnImageScanFailure(ctx context.Context, tx *sql.Tx, digestID, at int64) error {
	if !s.hist.Enabled {
		return nil
	}
	return openDigestGap(ctx, tx, digestID, at, digestGapFailed)
}

// openDigestGap opens the gap of a digest unless one is open (the first cause
// is kept).
func openDigestGap(ctx context.Context, tx *sql.Tx, digestID, at int64, kind string) error {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO digest_gaps(digest_id, from_at, kind) VALUES (?,?,?)`, digestID, at, kind)
	return err
}

// histPredecessorTransitions computes the transition of every distinct
// predecessor (container_deploy.prev_digest_id) of a digest that was scanned
// for the first time. One row per distinct pair, never per container.
func histPredecessorTransitions(ctx context.Context, tx *sql.Tx, digestID, at int64) error {
	prev, err := queryAllTx(ctx, tx, `SELECT DISTINCT prev_digest_id FROM container_deploy WHERE digest_id = ? AND prev_digest_id <> 0`,
		func(r *sql.Rows, v *int64) error { return r.Scan(v) }, digestID)
	if err != nil {
		return err
	}
	for _, p := range prev {
		if err := histTransition(ctx, tx, p, digestID, at); err != nil {
			return err
		}
	}
	return nil
}

// histTransition writes the image_transitions row of one pair once, when both
// digests have been scanned: fixed = keys (vuln, package) the old digest has
// and the new one has not, introduced = the reverse, both from the open lives.
func histTransition(ctx context.Context, tx *sql.Tx, from, to, at int64) error {
	if from == to || from == 0 || to == 0 {
		return nil
	}
	var scanned int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM hist_digests WHERE id IN (?, ?) AND first_scan_at IS NOT NULL`, from, to).Scan(&scanned); err != nil {
		return err
	}
	if scanned < 2 {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO image_transitions(from_digest_id, to_digest_id, fixed, introduced, computed_at)
 SELECT ?1, ?2,
  (SELECT COUNT(*) FROM (SELECT vuln_id, pkg FROM image_life WHERE digest_id = ?1 AND closed_at IS NULL
    EXCEPT SELECT vuln_id, pkg FROM image_life WHERE digest_id = ?2 AND closed_at IS NULL)),
  (SELECT COUNT(*) FROM (SELECT vuln_id, pkg FROM image_life WHERE digest_id = ?2 AND closed_at IS NULL
    EXCEPT SELECT vuln_id, pkg FROM image_life WHERE digest_id = ?1 AND closed_at IS NULL)),
  ?3`, from, to, at)
	return err
}

// ---- container deployments ----

type deployRow struct {
	id        int64
	container string
	digestID  int64
	ref       string
}

type deployWant struct {
	digest  string
	ref     string
	scanRef string // the scan reference of the container (proves the deployment, migration 0175)
}

// histSyncDeployments is the container hook (docs/HISTORY-DESIGN.md 2.1 item 6).
// histPkgHook.host calls it only when the container hash of the host differs
// from hist_hosts.ctr_hash (or the host returned): it brings the open
// container_deploy rows of the host in line with its docker list. A container
// that is gone closes its deployment, a changed digest closes it and opens the
// next with prev_digest_id, a new container opens one. baseline: the host has
// no recorded list yet (from_after = 0, not an event). prevGood is the time of
// the previous good docker list. A container whose digest is unknown keeps its
// deployment. Digests that lost their last deployment get retired_at, one that
// is deployed again clears it. The cost depends on the containers of this host
// only, never on how many hosts run an image.
func (s *Store) histSyncDeployments(ctx context.Context, tx *sql.Tx, hostID int64, cs []inventory.Container, at, prevGood int64, baseline bool) error {
	want := make(map[string]deployWant, len(cs))
	present := make(map[string]bool, len(cs))
	alts := map[string][]string{} // all digests of a name that is listed twice or more
	for _, c := range cs {
		present[c.Name] = true
		if c.ImageDigest == "" {
			continue
		}
		alts[c.Name] = append(alts[c.Name], c.ImageDigest)
		// one deployment per name: the smallest digest, whatever the list order (histPickDigest)
		if w, ok := want[c.Name]; !ok || c.ImageDigest < w.digest {
			want[c.Name] = deployWant{c.ImageDigest, c.ImageRef, c.ScanRef}
		}
	}
	open, err := queryAllTx(ctx, tx, `SELECT id, container, digest_id, image_ref FROM container_deploy WHERE host_id = ? AND to_at IS NULL`,
		func(r *sql.Rows, v *deployRow) error { return r.Scan(&v.id, &v.container, &v.digestID, &v.ref) }, hostID)
	if err != nil {
		return err
	}
	if prevGood <= 0 || prevGood > at {
		prevGood = at
	}
	after := prevGood
	if baseline {
		after = 0
	}
	ids := map[string]int64{}
	digestID := func(d string) (int64, error) {
		if id, ok := ids[d]; ok {
			return id, nil
		}
		var id int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM hist_digests WHERE digest = ?`, d).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			var res sql.Result
			if res, err = tx.ExecContext(ctx, `INSERT INTO hist_digests(digest, repo, first_seen) VALUES (?, '', ?)`, d, at); err == nil {
				id, err = res.LastInsertId()
			}
		}
		ids[d] = id
		return id, err
	}
	have := make(map[string]bool, len(open))
	prevOf := map[string]int64{} // container -> digest of the deployment closed for a change
	closed := map[int64]bool{}
	opened := map[int64]bool{}
	var pairs [][2]int64
	deploys := 0
	for i := range open {
		o := &open[i]
		w, ok := want[o.container]
		if !ok {
			if present[o.container] { // digest unknown: keep
				have[o.container] = true
				continue
			}
			if err := closeDeploy(ctx, tx, o.id, at, prevGood); err != nil {
				return err
			}
			closed[o.digestID] = true
			continue
		}
		id, err := digestID(w.digest)
		if err != nil {
			return err
		}
		same := id == o.digestID
		for _, a := range alts[o.container] { // an open deployment of another digest of the same name stays
			if same || a == w.digest {
				continue
			}
			aid, err := digestID(a)
			if err != nil {
				return err
			}
			same = same || aid == o.digestID
		}
		if same {
			have[o.container] = true
			if id == o.digestID && w.ref != "" && w.ref != o.ref { // a retag: same digest, no deployment change
				if _, err := tx.ExecContext(ctx, `UPDATE container_deploy SET image_ref = ? WHERE id = ?`, w.ref, o.id); err != nil {
					return err
				}
			}
			continue
		}
		if err := closeDeploy(ctx, tx, o.id, at, prevGood); err != nil {
			return err
		}
		closed[o.digestID] = true
		prevOf[o.container] = o.digestID
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if have[n] {
			continue
		}
		w := want[n]
		id, err := digestID(w.digest)
		if err != nil {
			return err
		}
		prev := prevOf[n]
		if baseline { // a baseline row is not an event and has no previous digest (VerifyHistory)
			prev = 0
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO container_deploy(host_id, container, digest_id, image_ref, from_at, from_after, prev_digest_id, scan_ref, proven)
 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?8<>'' AND (?8 LIKE 'local-image/%' OR EXISTS(SELECT 1 FROM image_ref_scans WHERE digest=?9 AND ref=?8 AND ok=1)))`,
			hostID, n, id, w.ref, at, after, prev, w.scanRef, w.digest); err != nil {
			return err
		}
		opened[id] = true
		if after > 0 {
			deploys++
		}
		if prev != 0 {
			pairs = append(pairs, [2]int64{prev, id})
		}
	}
	for id := range opened {
		if _, err := tx.ExecContext(ctx, `UPDATE hist_digests SET retired_at = NULL WHERE id = ? AND retired_at IS NOT NULL`, id); err != nil {
			return err
		}
	}
	for id := range closed {
		if err := retireIfUnused(ctx, tx, id, at); err != nil {
			return err
		}
	}
	for _, p := range pairs {
		if err := histTransition(ctx, tx, p[0], p[1], at); err != nil {
			return err
		}
	}
	return bumpActivity(ctx, tx, histDay(at), hostID, "deploys", deploys)
}

func closeDeploy(ctx context.Context, tx *sql.Tx, id, at, after int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE container_deploy SET to_at = MAX(?, from_at), to_after = ? WHERE id = ?`, at, after, id)
	return err
}

// retireIfUnused sets retired_at on a digest that no open deployment uses.
func retireIfUnused(ctx context.Context, tx *sql.Tx, digestID, at int64) error {
	_, err := tx.ExecContext(ctx, `UPDATE hist_digests SET retired_at = ? WHERE id = ? AND retired_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM container_deploy WHERE digest_id = ? AND to_at IS NULL)`, at, digestID, digestID)
	return err
}

// histSweepGoneDeploys closes the open deployments of hosts that have been gone
// since before cutoff, at the time they went missing, and retires the digests
// that lost their last one. Called by HistorySweepGone.
func (s *Store) histSweepGoneDeploys(ctx context.Context, cutoff int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	ids, err := queryAllTx(ctx, tx, `SELECT DISTINCT d.digest_id FROM container_deploy d JOIN hist_hosts h ON h.id = d.host_id
 WHERE d.to_at IS NULL AND h.gone_at IS NOT NULL AND h.gone_at <= ?`, func(r *sql.Rows, v *int64) error { return r.Scan(v) }, cutoff)
	if err != nil || len(ids) == 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE container_deploy SET to_at = MAX(h.gone_at, from_at) FROM hist_hosts h
 WHERE h.id = container_deploy.host_id AND container_deploy.to_at IS NULL AND h.gone_at IS NOT NULL AND h.gone_at <= ?`, cutoff); err != nil {
		return err
	}
	at := s.histNow()
	for _, id := range ids {
		if err := retireIfUnused(ctx, tx, id, at); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---- backfill ----

// historyImageBackfillBatch is the number of digests backfilled per transaction.
const historyImageBackfillBatch = 50

// HistoryBackfillImages opens an image life for every image_findings key of a
// digest that has no image_life row yet (opened_at = now, initial = 1: images
// have no first_seen), in batches of digests, one transaction each, resumable
// (position in history_state) and idempotent: a digest with any life row is left
// alone, so a second run writes nothing. Call it at start-up after SetHistory;
// it does nothing while history is disabled or once finished. A digest that is
// scanned before it is reached is synced by its own scan.
func (s *Store) HistoryBackfillImages(ctx context.Context) error {
	if !s.hist.Enabled {
		return nil
	}
	var state string
	if err := s.db.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k='images_backfill'`).Scan(&state); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if state == "done" {
		return nil
	}
	for {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		done, err := s.histBackfillImageBatch(ctx, tx)
		if err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		if done { // the backfill opened lives: the dates of the container findings follow them
			return s.rebuildContainerSeenTx(ctx)
		}
	}
}

func (s *Store) histBackfillImageBatch(ctx context.Context, tx *sql.Tx) (bool, error) {
	var pos int64
	var v string
	if err := tx.QueryRowContext(ctx, `SELECT v FROM history_state WHERE k='images_backfill_pos'`).Scan(&v); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if v != "" {
		pos, _ = strconv.ParseInt(v, 10, 64)
	}
	type dg struct {
		id     int64
		digest string
	}
	ds, err := queryAllTx(ctx, tx, `SELECT id, digest FROM hist_digests WHERE id > ? ORDER BY id LIMIT ?`,
		func(r *sql.Rows, d *dg) error { return r.Scan(&d.id, &d.digest) }, pos, historyImageBackfillBatch)
	if err != nil {
		return false, err
	}
	at := s.histNow()
	for _, d := range ds {
		var has int
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM image_life WHERE digest_id = ?)`, d.id).Scan(&has); err != nil {
			return false, err
		}
		if has == 1 {
			continue
		}
		res, err := tx.ExecContext(ctx, imageOpenSQL, d.id, at, 1, d.digest)
		if err != nil {
			return false, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE hist_digests SET first_scan_at = COALESCE(first_scan_at, ?1), scan_ok_at = COALESCE(scan_ok_at, ?1) WHERE id = ?2`, at, d.id); err != nil {
				return false, err
			}
		}
	}
	if len(ds) < historyImageBackfillBatch {
		_, err = tx.ExecContext(ctx, `INSERT INTO history_state(k,v) VALUES ('images_backfill','done') ON CONFLICT(k) DO UPDATE SET v='done'`)
		return true, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO history_state(k,v) VALUES ('images_backfill_pos',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`,
		strconv.FormatInt(ds[len(ds)-1].id, 10))
	return false, err
}

// HistoryHealDeploys is the self-heal of container_deploy: it runs the text of
// migration 0100 (one containers row per host and name, closes the open
// deployments that no longer match, opens a baseline row for every container
// without one) with "now" from the store clock. Idempotent and cheap (it reads
// the containers and the open deployments only). It returns the number of rows
// it wrote; nothing happens while history is disabled.
func (s *Store) HistoryHealDeploys(ctx context.Context) (int, error) {
	if !s.hist.Enabled {
		return 0, nil
	}
	body, err := migrationsFS.ReadFile("migrations/0100_repair_container_deploy_gap.sql")
	if err != nil {
		return 0, err
	}
	script := strings.ReplaceAll(string(body), "CAST(strftime('%s','now') AS INTEGER)", strconv.FormatInt(s.histNow(), 10))
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()
	var before, after int
	if err := conn.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before); err != nil {
		return 0, err
	}
	if _, err := conn.ExecContext(ctx, script); err != nil {
		return 0, err
	}
	if err := conn.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after); err != nil {
		return 0, err
	}
	return after - before, nil
}
