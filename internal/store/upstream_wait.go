package store

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"time"
)

// Waiting for upstream.
//
// A container finding is fixed by a new image. When every container of an image already runs the newest
// upstream release, and the image of that release still has the vulnerable package, the operator has no step.
// Such a finding is "waiting for upstream": its fixed_version is stored as '' (so it is in no fix list, no
// image update and no SLA clock, and its tier follows the rules for a finding without a fix) and waiting_fix
// keeps the version that fixes the package. It stays an open finding in every total and severity count.
//
// PatchSight does not read the tags of a registry. The newest upstream release is the one of the release
// check of the main software ([advisories] update_check). A digest waits only when every container that runs
// it is counted main software, its version equals a release that was read recently, and no other scanned image
// with the same reference is without the finding. Anything unknown leaves the finding fixable.

// upstreamReleaseMaxAge is how old the last successful release check may be. An older one could hide a
// newer release, so the findings are fixable again.
const upstreamReleaseMaxAge = 7 * 24 * time.Hour

// SyncUpstreamWait recomputes which images wait for upstream and applies the state to their findings. atNewest
// says that the installed version of an entry is its latest release. Run it after the containers or the
// releases changed.
func (s *Store) SyncUpstreamWait(ctx context.Context, atNewest func(MainSoftware) bool) error {
	want, err := s.upstreamWaitDigests(ctx, atNewest)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	// the digests that wait now, waited before, or still hold a waiting finding
	digests, err := queryStrings(ctx, tx, `SELECT digest FROM upstream_wait UNION SELECT digest FROM image_findings WHERE waiting_fix<>''`)
	if err != nil {
		return err
	}
	cur, err := queryAllTx(ctx, tx, `SELECT digest,release FROM upstream_wait`, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil {
		return err
	}
	old := make(map[string]string, len(cur))
	for _, c := range cur {
		old[c[0]] = c[1]
	}
	if !maps.Equal(old, want) { // nothing is written when nothing changed
		if _, err := tx.ExecContext(ctx, `DELETE FROM upstream_wait`); err != nil {
			return err
		}
		for d, rel := range want {
			if _, err := tx.ExecContext(ctx, `INSERT INTO upstream_wait(digest,release) VALUES (?,?)`, d, rel); err != nil {
				return err
			}
		}
	}
	for d := range want {
		digests = append(digests, d)
	}
	slices.Sort(digests)
	b := s.newBatch(tx)
	hosts := map[string]bool{}
	for _, d := range slices.Compact(digests) {
		if err := s.reapplyUpstreamWait(ctx, tx, b, hosts, d); err != nil {
			return err
		}
	}
	if err := b.flush(ctx); err != nil {
		return err
	}
	if len(hosts) > 0 {
		hs := make([]string, 0, len(hosts))
		for h := range hosts {
			hs = append(hs, h)
		}
		slices.Sort(hs)
		if err := s.refreshRollups(ctx, tx, hs, partImg); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// upstreamWaitDigests returns the digests that wait, with the release their containers run.
func (s *Store) upstreamWaitDigests(ctx context.Context, atNewest func(MainSoftware) bool) (map[string]string, error) {
	if !s.advisories.Enabled || !s.advisories.UpdateCheck {
		return nil, nil
	}
	mains, err := s.MainSoftwareAll(ctx)
	if err != nil {
		return nil, err
	}
	newest := map[[2]string]string{} // host, container -> release
	for _, m := range mains {
		if m.Kind != MainDocker || !m.Present || m.Release == nil {
			continue
		}
		ok, err := time.Parse(time.RFC3339Nano, m.Release.LastOK)
		if err != nil || s.now().Sub(ok) > upstreamReleaseMaxAge || !atNewest(m) {
			continue
		}
		newest[[2]string{m.Host, m.Ref}] = m.Release.Latest
	}
	if len(newest) == 0 {
		return nil, nil
	}
	cs, err := queryAll(ctx, s.db, `SELECT host,name,image_digest FROM containers WHERE image_digest<>''`,
		func(r *sql.Rows, x *[3]string) error { return r.Scan(&x[0], &x[1], &x[2]) })
	if err != nil {
		return nil, err
	}
	out, other := map[string]string{}, map[string]bool{}
	for _, c := range cs {
		if rel, ok := newest[[2]string{c[0], c[1]}]; ok {
			out[c[2]] = rel
		} else {
			other[c[2]] = true // one container that may have a step makes the whole image fixable
		}
	}
	for d := range other {
		delete(out, d)
	}
	return out, nil
}

// applyUpstreamWait sets the waiting state of the findings of a scan of digest, as it is before they are
// stored: the fixed version of a waiting finding moves to WaitingFix. fs holds the fixed versions of the
// scanner. It returns a new slice when something changes.
func applyUpstreamWait(ctx context.Context, tx *sql.Tx, digest string, fs []Finding) ([]Finding, error) {
	var waits bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM upstream_wait WHERE digest=?1)`, digest).Scan(&waits); err != nil || !waits {
		return fs, err
	}
	// Another scanned image with the same reference (a rebuild of the tag, seen on another host) without the
	// finding shows that a pull can fix it.
	siblings, err := queryStrings(ctx, tx, `SELECT DISTINCT o.image_digest FROM containers c JOIN containers o ON o.image_ref=c.image_ref AND o.image_digest<>c.image_digest
 JOIN image_scans s ON s.digest=o.image_digest AND s.ok=1 WHERE c.image_digest=?1 AND c.image_ref<>''`, digest)
	if err != nil {
		return nil, err
	}
	has := make([]map[imgKey]bool, len(siblings))
	for i, d := range siblings {
		keys, err := queryAllTx(ctx, tx, `SELECT vuln_id,pkg FROM image_findings WHERE digest=?1`,
			func(r *sql.Rows, k *imgKey) error { return r.Scan(&k.vuln, &k.pkg) }, d)
		if err != nil {
			return nil, err
		}
		has[i] = make(map[imgKey]bool, len(keys))
		for _, k := range keys {
			has[i][k] = true
		}
	}
	out := slices.Clone(fs)
	for i := range out {
		f := &out[i]
		if f.FixedVersion == "" || slices.ContainsFunc(has, func(m map[imgKey]bool) bool { return !m[imgKey{f.VulnID, f.Pkg}] }) {
			continue
		}
		f.WaitingFix, f.FixedVersion = f.FixedVersion, ""
	}
	return out, nil
}

// reapplyUpstreamWait applies the current waiting state to the stored findings of a digest. It does the
// same upkeep as a scan that changes rows (saveImageScan).
func (s *Store) reapplyUpstreamWait(ctx context.Context, tx *sql.Tx, b *aggBatch, hosts map[string]bool, digest string) error {
	ok, err := imageScanOK(ctx, tx, digest)
	if err != nil || ok != 1 {
		return err // findings of a failed scan are not shown; the next scan applies the state
	}
	stored, err := queryAllTx(ctx, tx, `SELECT vuln_id,pkg,installed,severity,fixed_version,waiting_fix,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,vex_status,vex_statement,vex_source,vex_url,ecosystem,path
FROM image_findings WHERE digest=?1`, func(r *sql.Rows, f *Finding) error {
		return r.Scan(&f.VulnID, &f.Pkg, &f.Installed, &f.Severity, &f.FixedVersion, &f.WaitingFix, &f.Status, &f.Title, &f.URL,
			&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &f.VexStatus, &f.VexStatement, &f.VexSource, &f.VexURL, &f.Ecosystem, &f.Path)
	}, digest)
	if err != nil {
		return err
	}
	scanned := slices.Clone(stored) // as the scanner reported them
	for i := range scanned {
		if f := &scanned[i]; f.WaitingFix != "" {
			f.FixedVersion, f.WaitingFix = f.WaitingFix, ""
		}
	}
	fs, err := applyUpstreamWait(ctx, tx, digest, scanned)
	if err != nil {
		return err
	}
	changed, delta, err := diffImageFindings(ctx, tx, b, digest, fs)
	if err != nil || changed == 0 {
		return err
	}
	if err := s.refreshFunnelImage(ctx, tx, digest); err != nil {
		return err
	}
	if s.hist.Enabled {
		if err := s.histReapplyImage(ctx, tx, digest, fs); err != nil {
			return err
		}
	}
	if err := applyDigestCountsDelta(ctx, tx, digest, delta); err != nil {
		return err
	}
	if err := b.addDigestDelta(ctx, digest, delta); err != nil {
		return err
	}
	if err := refreshImageSummary(ctx, tx, digest); err != nil {
		return err
	}
	if err := refreshImageClassCells(ctx, tx, digest); err != nil {
		return err
	}
	vulns := []string{}
	for v := range b.imgVulns[digest] {
		vulns = append(vulns, v)
	}
	if err := s.refreshSeenDigest(ctx, tx, digest, vulns); err != nil {
		return err
	}
	hl, err := rollupHostsOfDigest(ctx, tx, digest)
	for _, h := range hl {
		hosts[h] = true
	}
	return err
}

// histReapplyImage moves the open lives of a digest to the findings fs. It is no scan: nothing is closed and
// no scan gap changes.
func (s *Store) histReapplyImage(ctx context.Context, tx *sql.Tx, digest string, fs []Finding) error {
	var id int64
	var limits string
	err := tx.QueryRowContext(ctx, `SELECT h.id, s.limits FROM hist_digests h JOIN image_scans s ON s.digest=h.digest WHERE h.digest=?1`, digest).Scan(&id, &limits)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := histSyncImageLives(ctx, tx, histImageScanInput{DigestID: id, At: s.histNow(), Findings: fs}, false); err != nil {
		return err
	}
	hash := histImageHash(fs)
	if limits != "" {
		hash = "" // the lives may hold keys the scan no longer shows
	}
	_, err = tx.ExecContext(ctx, `UPDATE hist_digests SET life_hash=? WHERE id=?`, hash, id)
	return err
}
