package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"patchsight/internal/images"
)

// Waiting for upstream.
//
// A container finding is fixed by a new image. When there is no newer image with the fix, the operator has no
// step. Such a finding is "waiting for upstream": its fixed_version is stored as '' (so it is in no fix list,
// no image update and no SLA clock, and its tier follows the rules for a finding without a fix) and
// waiting_fix keeps the version that fixes the package. It stays an open finding in every total and severity
// count.
//
// PatchSight does not read the tags of a registry. There are two ways to know that no newer image helps:
//
//  1. Release: every container that runs the digest is counted main software and its version equals a
//     release of the release check ([advisories] update_check) that was read recently. All findings wait.
//  2. Newer image (upstream_newer.go): a scanned image of the same repository with a newer version still has
//     the finding, and no such image is without it. Findings of OS and language packages wait, each on its own.
//
// Both ways are only for images that the operator cannot rebuild (upstreamOnly): an own image can take the fixed
// package at any time. In both ways another scanned image with the same reference that is without the finding
// makes it fixable.
// Anything unknown leaves the finding fixable.
//
// upstream_wait.release holds the release (way 1), or the digests of the newer images (way 2).

// upstreamReleaseMaxAge is how old the last successful release check may be. An older one could hide a
// newer release, so the findings are fixable again.
const upstreamReleaseMaxAge = 7 * 24 * time.Hour

// SetImageProxies sets [images] proxies (upstream registry -> proxy-cache prefix), which names the upstream
// repository of an image that is read through a proxy cache (images.Origins). Set it at startup, before the
// collector runs.
func (s *Store) SetImageProxies(proxies map[string]string) { s.imageProxies = maps.Clone(proxies) }

// upstreamState is what SyncUpstreamWait remembers between runs, so that it reads the findings of an image again
// only when something that decides its waiting state changed. It lives in memory: the first run after a start
// reads every waiting image. Only this process writes image findings.
type upstreamState struct {
	run  sync.Mutex // one SyncUpstreamWait at a time: seen is published in the order of the commits
	mu   sync.Mutex
	gen  map[string]uint64 // digest -> number of its scans that changed what is stored
	seen map[string]string // digest -> upstreamInputs of its last applied state
}

func newUpstreamState() *upstreamState {
	return &upstreamState{gen: map[string]uint64{}, seen: map[string]string{}}
}

// changed records that the findings of digest, or whether they count, may differ now.
func (u *upstreamState) changed(digest string) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.gen[digest]++
}

// refIndex links the digests that run under the same image reference.
type refIndex struct {
	digests map[string][]string // reference key -> digests
	keys    map[string][]string // digest -> reference keys
}

// refKeys are the names under which an image reference is "the same reference": itself, and repository and tag
// of each upstream that it can mean, so that a pull through a proxy cache and a direct pull match.
func (s *Store) refKeys(ref string) []string {
	keys := []string{ref}
	tag := imageTag(ref)
	if tag == "" {
		if strings.Contains(ref, "@") {
			return keys // pinned by digest without a tag: no other image has this reference
		}
		tag = "latest"
	}
	for _, o := range images.Origins(ref, s.imageProxies) {
		keys = append(keys, o+":"+tag)
	}
	return keys
}

// readRefIndex reads the index of all containers, or with only set, enough of it for that digest: every
// reference that can mean the same contains the last part of the repository name.
func (s *Store) readRefIndex(ctx context.Context, tx *sql.Tx, only string) (*refIndex, error) {
	q, args := `SELECT DISTINCT image_ref,image_digest FROM containers WHERE image_ref<>'' AND image_digest<>''`, []any{}
	if only != "" {
		refs, err := queryStrings(ctx, tx, `SELECT DISTINCT image_ref FROM containers WHERE image_digest=?1 AND image_ref<>''`, only)
		if err != nil || len(refs) == 0 {
			return &refIndex{}, err
		}
		var conds []string
		for _, ref := range refs {
			name := ImageRepo(ref)
			args = append(args, name[strings.LastIndex(name, "/")+1:])
			conds = append(conds, "instr(image_ref,?)>0")
		}
		q += " AND (" + strings.Join(conds, " OR ") + ")"
	}
	rows, err := queryAllTx(ctx, tx, q, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) }, args...)
	if err != nil {
		return nil, err
	}
	x := &refIndex{digests: map[string][]string{}, keys: map[string][]string{}}
	known := map[string][]string{}
	for _, r := range rows {
		keys, ok := known[r[0]]
		if !ok {
			keys = s.refKeys(r[0])
			known[r[0]] = keys
		}
		for _, k := range keys {
			x.digests[k] = append(x.digests[k], r[1])
			x.keys[r[1]] = append(x.keys[r[1]], k)
		}
	}
	return x, nil
}

// others returns the other digests that run under a reference of digest.
func (x *refIndex) others(digest string) []string {
	var out []string
	for _, k := range x.keys[digest] {
		for _, d := range x.digests[k] {
			if d != digest {
				out = append(out, d)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// upstreamInputs describes, for each of the digests, everything applyUpstreamWait decides from: the waiting
// state, and the scan state of the image itself, of the newer images and of the other images with the same
// reference. The state of the images of one reference is hashed once, so that a tag with many digests does not
// cost their square.
func (s *Store) upstreamInputs(ctx context.Context, tx *sql.Tx, x *refIndex, digests []string, want map[string]string) (map[string]string, error) {
	oks, err := queryAllTx(ctx, tx, `SELECT digest,ok FROM image_scans`, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil {
		return nil, err
	}
	ok := make(map[string]string, len(oks))
	for _, o := range oks {
		ok[o[0]] = o[1]
	}
	s.upstream.mu.Lock()
	defer s.upstream.mu.Unlock()
	maps.DeleteFunc(s.upstream.gen, func(d string, _ uint64) bool { _, stored := ok[d]; return !stored }) // pruned
	state := func(b io.Writer, d string) { _, _ = fmt.Fprintf(b, "|%s %s %d", d, ok[d], s.upstream.gen[d]) }
	groups := map[string]string{}
	group := func(k string) string {
		h, done := groups[k]
		if !done {
			ds := slices.Clone(x.digests[k])
			slices.Sort(ds)
			sum := sha256.New()
			for _, d := range slices.Compact(ds) {
				state(sum, d)
			}
			h = string(sum.Sum(nil))
			groups[k] = h
		}
		return h
	}
	out := make(map[string]string, len(digests))
	for _, d := range digests {
		var b strings.Builder
		b.WriteString(want[d])
		state(&b, d)
		if strings.HasPrefix(want[d], "sha256:") {
			for _, o := range strings.Fields(want[d]) {
				state(&b, o)
			}
		}
		for _, k := range x.keys[d] {
			b.WriteString(group(k))
		}
		out[d] = b.String()
	}
	return out, nil
}

// SyncUpstreamWait recomputes which images wait for upstream and applies the state to their findings. atNewest
// says that the installed version of an entry is its latest release. Run it after the containers or the
// releases changed.
func (s *Store) SyncUpstreamWait(ctx context.Context, atNewest func(MainSoftware) bool) error {
	s.upstream.run.Lock()
	defer s.upstream.run.Unlock()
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
	digests = slices.Compact(digests)
	refs, err := s.readRefIndex(ctx, tx, "")
	if err != nil {
		return err
	}
	inputs, err := s.upstreamInputs(ctx, tx, refs, digests, want)
	if err != nil {
		return err
	}
	b := s.newBatch(tx)
	hosts := map[string]bool{}
	for _, d := range digests {
		if s.upstream.applied(d, inputs[d]) {
			continue
		}
		if err := s.reapplyUpstreamWait(ctx, tx, b, refs, hosts, d); err != nil {
			return err
		}
	}
	if err := s.commitImageBatch(ctx, tx, b, hosts); err != nil {
		return err
	}
	s.upstream.remember(inputs)
	return nil
}

func (u *upstreamState) applied(digest, inputs string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.seen[digest] == inputs
}

// remember replaces the applied states with those of a committed run.
func (u *upstreamState) remember(inputs map[string]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seen = inputs
}

// upstreamWaitDigests returns the digests that may wait, with the value of upstream_wait.release.
func (s *Store) upstreamWaitDigests(ctx context.Context, atNewest func(MainSoftware) bool) (map[string]string, error) {
	mains := sync.OnceValues(func() ([]MainSoftware, error) { return s.MainSoftwareAll(ctx) })
	cs, err := s.upstreamContainers(ctx)
	if err != nil {
		return nil, err
	}
	out, err := s.newerImages(cs, mains)
	if err != nil {
		return nil, err
	}
	released, err := s.atReleaseDigests(ctx, mains, atNewest)
	if err != nil {
		return nil, err
	}
	maps.Copy(out, released) // the release covers all findings of the digest
	upstream := s.upstreamOnly(cs)
	maps.DeleteFunc(out, func(d, _ string) bool { return !upstream[d] })
	return out, nil
}

// atReleaseDigests returns the digests whose containers all run the newest release, with that release.
func (s *Store) atReleaseDigests(ctx context.Context, all func() ([]MainSoftware, error), atNewest func(MainSoftware) bool) (map[string]string, error) {
	if !s.advisories.Enabled || !s.advisories.UpdateCheck {
		return nil, nil
	}
	mains, err := all()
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
// scanner. x is the reference index, nil to read it for this digest. It returns a new slice when something
// changes.
func (s *Store) applyUpstreamWait(ctx context.Context, tx *sql.Tx, x *refIndex, digest string, fs []Finding) ([]Finding, error) {
	var release string
	err := tx.QueryRowContext(ctx, `SELECT release FROM upstream_wait WHERE digest=?1`, digest).Scan(&release)
	if errors.Is(err, sql.ErrNoRows) {
		return fs, nil
	}
	if err != nil {
		return nil, err
	}
	var newer []string // way 2: the newer images, which must all still have the finding
	if strings.HasPrefix(release, "sha256:") {
		newer = strings.Fields(release)
	}
	for _, d := range newer {
		if ok, err := imageScanOK(ctx, tx, d); err != nil || ok != 1 {
			return fs, err
		}
	}
	// Another scanned image with the same reference (a rebuild of the tag, seen on another host) without the
	// finding shows that a pull can fix it.
	if x == nil {
		if x, err = s.readRefIndex(ctx, tx, digest); err != nil {
			return nil, err
		}
	}
	others := newer
	for _, d := range x.others(digest) {
		ok, err := imageScanOK(ctx, tx, d)
		if err != nil {
			return nil, err
		}
		if ok != 1 {
			// an image of the same reference without a successful scan is unknown: it may be a fixed
			// rebuild, so the finding stays fixable
			return fs, nil
		}
		others = append(others, d)
	}
	has := make([]map[imgKey]bool, len(others))
	for i, d := range others {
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
func (s *Store) reapplyUpstreamWait(ctx context.Context, tx *sql.Tx, b *aggBatch, x *refIndex, hosts map[string]bool, digest string) error {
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
	fs, err := s.applyUpstreamWait(ctx, tx, x, digest, scanned)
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
