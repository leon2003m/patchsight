package store

import (
	"context"
	"database/sql"
	"patchsight/internal/images"
	"slices"
	"strings"

	"patchsight/internal/inventory"
)

// Image scan states of a container as shown to users.
const (
	ImageScanned = "scanned" // a scan succeeded: counts are real, zero included
	ImagePending = "pending" // scannable, but no result yet
	ImageFailed  = "failed"  // the last scan attempt failed
	ImageSkipped = "skipped" // not scannable, see Reason
	// ImageMissing: the registry no longer has this digest (it left the proxy
	// cache). It cannot be scanned there. Not covered, never clean.
	ImageMissing = "missing"
	// ImageLimited: a scan succeeded and its findings are shown, but Trivy
	// could not judge the image completely (see Limits): not covered.
	ImageLimited = "limited"
)

// Image scan limits (stored in image_scans.limits, fixed strings). The host
// limits LimitOSEOL, LimitOSUnknown and LimitFindingsRejected apply to images
// as well.
const (
	// LimitNoOS: Trivy found no OS and no packages of any kind in the image
	// (typically a busybox or scratch image): nothing was judged.
	LimitNoOS = "no-os-no-packages"
	// LimitHarborStalePrefix starts the limit of an image whose findings come
	// from a Harbor report older than seven days; the report date (YYYY-MM-DD)
	// follows. Harbor blocked the pull, so Trivy could not scan the image.
	LimitHarborStalePrefix = "harbor-stale:"
)

// LimitText is the fixed sentence the UI shows for a limit code.
func LimitText(code string) string {
	switch code {
	case LimitOSEOL:
		return "the OS release is end of life: the vulnerability data for it has stopped, so few or no findings do not mean clean"
	case LimitOSUnknown:
		return "the Trivy DB has no data for this OS release (newer than the DB?): no findings does not mean clean"
	case LimitFindingsRejected:
		return "some report entries failed validation and were dropped: CVEs may be missing"
	case LimitFindingsCapped:
		return "there are more findings than PatchSight keeps; the lowest severities were dropped"
	case LimitNoOS:
		return "no operating system and no packages could be detected in the image: nothing was checked"
	case LimitLocalOSOnly:
		return "the image was scanned from the package list that the host reported: only the OS packages were scanned. Language packages, binaries copied into the image and other files in the image were not scanned"
	case LimitScanOutdated:
		return "the inventory changed since the last scan: the findings shown are from the earlier inventory until the next scan"
	case LimitLangOutdated:
		return "the Python/npm list of the host is older than 24 hours: the findings shown are from that list"
	case LimitLangTruncated:
		return "the host cut its Python/npm list at the limit: not every package was checked"
	}
	if e, ok := strings.CutPrefix(code, LimitRegistryFailedPrefix); ok {
		return "the scan from the registry failed (" + e + "), so only the OS package list of the host was scanned"
	}
	if d, ok := strings.CutPrefix(code, LimitHarborStalePrefix); ok {
		return "Harbor report from " + d + ", older than 7 days: findings may be out of date"
	}
	return code
}

// MaxImageFindingsShown bounds the CVE rows listed per container on a page.
const MaxImageFindingsShown = 200

// NotInRegistryPrefix starts the stored error of an image whose digest the
// registry (Harbor) no longer has. imageScanState maps it to ImageMissing.
const NotInRegistryPrefix = "image not in registry"

// NotInRegistryHint is the fixed sentence the UI shows for ImageMissing.
const NotInRegistryHint = "Image not in the registry: push it to a scanned registry or redeploy the container on a registry image"

// containerNotScanned is a SQL condition on a row c of containers: no
// successful scan covers the container. Skipped, pending and failed all
// count, so "not scanned" is never reported as clean.
const containerNotScanned = `NOT (c.ref_ok=1 AND EXISTS(SELECT 1 FROM image_scans s WHERE s.digest=c.image_digest AND s.ok=1 AND s.limits=''))`

// ctrScanJoin joins a row c of containers with its scan facts: image_scans s only when the
// container counts (ref_ok=1), else the attempt through its own reference (image_ref_scans rr).
// ctrScanOK and ctrScanErr are the ok flag and error for imageScanState.
const ctrScanJoin = `LEFT JOIN image_scans s ON s.digest=c.image_digest AND (c.ref_ok=1 OR (s.ok=0 AND s.ref=c.scan_ref))
 LEFT JOIN image_ref_scans rr ON c.ref_ok=0 AND c.scan_ref<>'' AND rr.digest=c.image_digest AND rr.ref=c.scan_ref`

// ctrScanOK is image_scans.ok for a counted container, else 0 (a failed attempt through its own
// reference: a try in image_ref_scans or the failure of the digest stored for this reference) or
// ImageRefUnproven. The failure of another reference is not shown: its text can name that reference.
const ctrScanOK = `(CASE WHEN c.ref_ok=1 THEN COALESCE(s.ok,-1) WHEN COALESCE(rr.error,'')<>'' OR s.ok=0 THEN 0 ELSE -2 END)`

// ctrScanErr is the error that goes with ctrScanOK.
const ctrScanErr = `(CASE WHEN c.ref_ok=1 THEN COALESCE(s.error,'') WHEN COALESCE(rr.error,'')<>'' THEN rr.error ELSE COALESCE(s.error,'') END)`

// ImageFinding is one CVE in a scanned container image.
type ImageFinding struct {
	Pkg, Installed, VulnID, Severity, FixedVersion, Status, Title, URL string
	// Derived fields, see Finding.
	AttackVector, PrivRequired, UserInteraction, Impact string
	RemoteUnauth                                        bool
	// KEV: the CVE is on the CISA KEV catalogue (stored with the row).
	KEV bool
	// Assessment is the current assessment of (host, image repository, CVE) for
	// the container the finding was read for, nil if there is none (see
	// assess_image.go). Derived, never stored.
	Assessment *Assessment
	// Vex is the maintainer's VEX statement (nil = none). Lowered is set when it
	// moved the finding to the lowest tier (see MaintainerVex).
	Vex *MaintainerVex
}

// ContainerView is a container with its image scan result.
type ContainerView struct {
	inventory.Container
	Scan   string // ImageScanned | ImageLimited | ImagePending | ImageFailed | ImageMissing | ImageSkipped
	Reason string // why not scanned (skip reason or scan error); "" when scanned
	// Source is where the findings came from: "" = PatchSight's own Trivy run,
	// SourceHarbor = the registry's report (Trivy could not pull the image).
	Source string
	// Proxy is the pull-through proxy prefix the image was scanned through
	// ("" = scanned on its own registry); derived from ScanRef.
	Proxy string
	// Limits are the fixed reasons (Limit*) of an ImageLimited scan.
	Limits []string
	// Valid only if Scan == ImageScanned or ImageLimited.
	Severities Severities
	Total      int
	Now        int // findings of priority "now" (all of them, not only those shown)
	Rejected   int // report entries dropped by validation
	Findings   []ImageFinding
	// Repo is the image repository an assessment of this container's findings
	// is keyed by ("" = not assessable: no valid scan reference).
	Repo string
	// Assessed are the findings of this container with a current, unexpired
	// not_affected assessment of (host, Repo, CVE). They are not in Findings,
	// Total, Severities or Now (they are not open). At most MaxImageFindingsShown;
	// AssessedTotal is exact.
	Assessed      []ImageFinding
	AssessedTotal int
}

// ImageTarget is an image digest the image scanner should look at.
type ImageTarget struct {
	Digest, Ref string
	Known       bool // a scan was attempted before
	OK          bool
	DBVersion   string
	ScannedAt   string
	Error       string // error of the last failed attempt ("" after a success)
}

// ImageTargets lists the distinct digests of scannable containers, never
// scanned ones first, then the least recently attempted.
func (s *Store) ImageTargets(ctx context.Context) ([]ImageTarget, error) {
	return queryAll(ctx, s.db, `
SELECT c.image_digest, MIN(c.scan_ref), s.digest IS NOT NULL, COALESCE(s.ok,0), COALESCE(s.db_version,''), COALESCE(s.scanned_at,''), CASE WHEN COALESCE(s.ok,0)=1 THEN '' ELSE COALESCE(s.error,'') END
FROM (`+imageRefUnion+`) c LEFT JOIN image_scans s ON s.digest=c.image_digest
WHERE c.scan_ref<>'' AND c.scan_ref NOT LIKE 'local-image/%' GROUP BY c.image_digest
ORDER BY s.digest IS NOT NULL, COALESCE(s.scanned_at,''), c.image_digest`,
		scanImageTarget)
}

// scanImageTarget reads the columns digest, ref, known, ok, db_version, scanned_at, error.
func scanImageTarget(r *sql.Rows, t *ImageTarget) error {
	return r.Scan(&t.Digest, &t.Ref, &t.Known, &t.OK, &t.DBVersion, &t.ScannedAt, &t.Error)
}

// imageRefUnion lists (host, digest, scan reference) of every image reference that
// containers use: the container's own and the registry reference of a locally
// built image.
const imageRefUnion = `SELECT host, image_digest, scan_ref FROM containers UNION ALL SELECT host, registry_digest, registry_ref FROM containers WHERE registry_digest<>''`

// ImageScanRefs lists up to limit scan references of the digest that the scanner
// may try now, best first. A reference that failed and is still in its retry wait
// (image_ref_scans.retry_at after now) is left out. A reference that a scan has
// proven comes first. The others are dealt fairly across hosts: every host gets
// one reference before any host gets a second one, so a host that names many
// bogus repositories cannot keep the references of other hosts out of the first
// tries. now is Unix seconds.
func (s *Store) ImageScanRefs(ctx context.Context, digest string, limit int, now int64) ([]string, error) {
	return queryAll(ctx, s.db, `
WITH c AS (SELECT DISTINCT host, scan_ref AS ref FROM (`+imageRefUnion+`)
  WHERE image_digest=?1 AND scan_ref<>'' AND scan_ref NOT LIKE 'local-image/%'),
w AS (SELECT c.host, c.ref, COALESCE(r.ok,0) AS ok FROM c LEFT JOIN image_ref_scans r ON r.digest=?1 AND r.ref=c.ref
  WHERE COALESCE(r.retry_at,0)<=?2),
n AS (SELECT ref, ok, ROW_NUMBER() OVER (PARTITION BY host ORDER BY ok DESC, ref) AS rn FROM w)
SELECT ref FROM n GROUP BY ref ORDER BY MAX(ok) DESC, MIN(rn), ref LIMIT ?3`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, digest, now, limit)
}

// ImageTodoDigests lists the digests that have a scan reference no scan has proven
// and that is not in its retry wait (now is Unix seconds). Such a digest is due
// for a scan even when its digest-wide retry time has not come.
func (s *Store) ImageTodoDigests(ctx context.Context, now int64) (map[string]bool, error) {
	ds, err := queryAll(ctx, s.db, `SELECT DISTINCT u.image_digest FROM (`+imageRefUnion+`) u
WHERE u.scan_ref<>'' AND u.scan_ref NOT LIKE 'local-image/%'
  AND NOT EXISTS(SELECT 1 FROM image_ref_scans r WHERE r.digest=u.image_digest AND r.ref=u.scan_ref AND (r.ok=1 OR r.retry_at>?1))`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) }, now)
	m := make(map[string]bool, len(ds))
	for _, d := range ds {
		m[d] = true
	}
	return m, err
}

// SaveImageRefFailure records that a scan of the digest through ref failed. The
// scanner skips the reference until retryAt (Unix seconds). It never changes the
// result of the digest (see SaveImageScanFailure for that), and it keeps the proof
// of a reference that scanned successfully before.
func (s *Store) SaveImageRefFailure(ctx context.Context, digest, ref, msg string, retryAt int64) error {
	if len(msg) > 300 {
		msg = strings.ToValidUTF8(msg[:300], "?")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO image_ref_scans(digest,ref,ok,error,scanned_at,retry_at) VALUES (?1,?2,0,?3,?4,?5)
		 ON CONFLICT(digest,ref) DO UPDATE SET error=excluded.error, scanned_at=excluded.scanned_at, retry_at=excluded.retry_at`,
		digest, ref, msg, s.ts(), retryAt)
	return err
}

// MultiRepoDigests is the set of digests that containers reach through more
// than one distinct scan reference (repository). A repository-bound statement
// such as an OCI VEX attestation cannot be trusted for such a digest: the
// result is stored per digest, and the repository was chosen by a host.
func (s *Store) MultiRepoDigests(ctx context.Context) (map[string]bool, error) {
	ds, err := queryAll(ctx, s.db, `SELECT image_digest FROM (`+imageRefUnion+`) WHERE scan_ref<>'' AND scan_ref NOT LIKE 'local-image/%' GROUP BY image_digest HAVING COUNT(DISTINCT scan_ref)>1`,
		func(r *sql.Rows, v *string) error { return r.Scan(v) })
	m := make(map[string]bool, len(ds))
	for _, d := range ds {
		m[d] = true
	}
	return m, err
}

// ImageHasVEX reports whether the stored findings of the digest carry a VEX status.
func (s *Store) ImageHasVEX(ctx context.Context, digest string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM image_findings WHERE digest=?1 AND vex_status<>'')`, digest).Scan(&n)
	return n == 1, err
}

// HostImageTarget is an ImageTarget as used by one host. A digest used by
// several hosts appears once per host.
type HostImageTarget struct {
	Host string
	ImageTarget
}

// ImageQueue lists every (host, digest) pair of scannable containers with the
// scan state of the digest, in no particular order. The scanner picks from it
// per host (see vuln.ImageScanner), so the images of one host cannot keep the
// images of other hosts waiting.
func (s *Store) ImageQueue(ctx context.Context) ([]HostImageTarget, error) {
	return queryAll(ctx, s.db, `
SELECT c.host, c.image_digest, MIN(c.scan_ref), s.digest IS NOT NULL, COALESCE(s.ok,0), COALESCE(s.db_version,''), COALESCE(s.scanned_at,''), CASE WHEN COALESCE(s.ok,0)=1 THEN '' ELSE COALESCE(s.error,'') END
FROM (`+imageRefUnion+`) c LEFT JOIN image_scans s ON s.digest=c.image_digest
WHERE c.scan_ref<>'' AND c.scan_ref NOT LIKE 'local-image/%' GROUP BY c.host, c.image_digest`,
		func(r *sql.Rows, t *HostImageTarget) error {
			return r.Scan(&t.Host, &t.Digest, &t.Ref, &t.Known, &t.OK, &t.DBVersion, &t.ScannedAt, &t.Error)
		})
}

// SaveImageScan replaces the findings of the digest and records a successful
// scan with the given DB version.
func (s *Store) SaveImageScan(ctx context.Context, digest, ref, dbVersion string, rejected int, fs []Finding) error {
	return s.SaveImageScanLimits(ctx, digest, ref, dbVersion, rejected, fs, nil)
}

// SaveImageScanLimits is SaveImageScan that also records why the scan could
// not judge the image completely (Limit* values). The findings are stored
// either way; with limits the image does not count as covered.
func (s *Store) SaveImageScanLimits(ctx context.Context, digest, ref, dbVersion string, rejected int, fs []Finding, limits []string) error {
	return s.SaveImageScanSource(ctx, digest, ref, dbVersion, "", rejected, fs, limits)
}

// SourceHarbor marks an image scan that was taken from the registry's own
// vulnerability report (Harbor) because Trivy could not pull the image.
const SourceHarbor = "Harbor report"

// SaveImageScanSource is SaveImageScanLimits that also records where the
// findings came from ("" = PatchSight's own Trivy run, else a Source* value).
func (s *Store) SaveImageScanSource(ctx context.Context, digest, ref, dbVersion, source string, rejected int, fs []Finding, limits []string) error {
	return s.SaveImageScans(ctx, []ImageScanInput{{Digest: digest, Ref: ref, DBVersion: dbVersion, Source: source, Rejected: rejected, Findings: fs, Limits: limits}})
}

// ImageScanInput is one successful image scan for SaveImageScans.
type ImageScanInput struct {
	Digest, Ref, DBVersion, Source string
	Rejected                       int
	Findings                       []Finding
	Limits                         []string
}

// imageBatchFindings bounds the findings of one SaveImageScans transaction: the
// scans of a chunk share one flush of the cve_agg deltas (a CVE that many images
// have is rewritten once, not once per image).
const imageBatchFindings = 250000

// SaveImageScans stores many successful scans, as the same number of
// SaveImageScanSource calls would, but in few transactions: the aggregate deltas
// (cve_agg, count_rollup) of the scans of a transaction are summed and flushed
// once, and the host rollups are refreshed once. Every committed transaction
// leaves the aggregates consistent. Scans of one digest keep their order.
func (s *Store) SaveImageScans(ctx context.Context, scans []ImageScanInput) error {
	for len(scans) > 0 {
		n, fn := 0, 0
		for n < len(scans) && (n == 0 || fn < imageBatchFindings) {
			fn += len(scans[n].Findings)
			n++
		}
		if err := s.saveImageScansTx(ctx, scans[:n]); err != nil {
			return err
		}
		scans = scans[n:]
	}
	return nil
}

func (s *Store) saveImageScansTx(ctx context.Context, scans []ImageScanInput) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	b := s.newBatch(tx)
	hosts := map[string]bool{}
	for _, in := range scans {
		if err := s.saveImageScan(ctx, tx, b, hosts, in); err != nil {
			return err
		}
	}
	return s.commitImageBatch(ctx, tx, b, hosts)
}

// commitImageBatch flushes b, refreshes the image rollups of hosts and commits tx.
func (s *Store) commitImageBatch(ctx context.Context, tx *sql.Tx, b *aggBatch, hosts map[string]bool) error {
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

// saveImageScan applies one scan inside tx. The aggregate deltas go to b (the
// caller flushes), the hosts whose image rollup changes are added to hosts.
func (s *Store) saveImageScan(ctx context.Context, tx *sql.Tx, b *aggBatch, hosts map[string]bool, in ImageScanInput) error {
	digest := in.Digest
	okBefore, err := imageScanOK(ctx, tx, digest)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO image_scans(digest,ref,db_version,scanned_at,ok,error,rejected,limits,source) VALUES (?,?,?,?,1,'',?,?,?)
		 ON CONFLICT(digest) DO UPDATE SET ref=excluded.ref, db_version=excluded.db_version,
		   scanned_at=excluded.scanned_at, ok=1, error='', rejected=excluded.rejected, limits=excluded.limits, source=excluded.source`,
		digest, in.Ref, in.DBVersion, s.ts(), in.Rejected, strings.Join(in.Limits, ","), in.Source); err != nil {
		return err
	}
	if err := recordRefProven(ctx, tx, digest, in.Ref, s.ts()); err != nil {
		return err
	}
	hs, err := s.histTouchDigest(ctx, tx, digest, in.Ref, s.histNow(), true) // patch history dimension (history.go)
	if err != nil {
		return err
	}
	// The proof can make containers of other hosts count (same digest, same reference). When the
	// digest counted before, they get the old facts first; the delta below then moves every edge
	// to the new facts. When it did not count, all edges get the new facts below.
	flipped, err := b.flipRefOK(ctx, digest)
	if err != nil {
		return err
	}
	if okBefore == 1 && len(flipped) > 0 {
		of, err := readFacts(ctx, tx, digest)
		if err != nil {
			return err
		}
		for _, e := range flipped {
			for _, sc := range tenantScopes(e.tenant) {
				b.addFacts(sc, e.hid, e.m, 1, of)
			}
			hosts[e.host] = true
		}
		fh := make([]string, len(flipped))
		for i, e := range flipped {
			fh[i] = e.host
		}
		if err := s.refreshSeenHosts(ctx, tx, fh); err != nil {
			return err
		}
	}
	if in.Findings, err = s.applyUpstreamWait(ctx, tx, nil, digest, in.Findings); err != nil {
		return err
	}
	changed, rowDelta, err := diffImageFindings(ctx, tx, b, digest, in.Findings)
	if err != nil {
		return err
	}
	if changed > 0 || okBefore != 1 {
		s.upstream.changed(digest) // an image that waits because of this one is evaluated again
		if err := s.refreshFunnelImage(ctx, tx, digest); err != nil {
			return err
		}
	}
	if err := s.histOnImageScan(ctx, tx, histImageScanInput{Digest: digest, DigestID: hs.ID, FirstScan: hs.FirstScan, At: s.histNow(),
		Ref: in.Ref, Source: in.Source, Rejected: in.Rejected, Findings: in.Findings, Limits: in.Limits}); err != nil { // patch history hook
		return err
	}
	if okBefore == 1 && changed == 0 && len(flipped) == 0 {
		// Nothing differs and the scan counted before: the summary and the image
		// rollup of every host that runs the digest read only the findings and the
		// ok flag, so they are as they were (an image on thousands of hosts is not
		// rewritten on every DB version).
		return nil
	}
	switch {
	case okBefore == 1: // the digest counted before: the facts change by those of the changed rows
		if err := applyDigestCountsDelta(ctx, tx, digest, rowDelta); err != nil {
			return err
		}
		if err := b.addDigestDelta(ctx, digest, rowDelta); err != nil {
			return err
		}
	default: // the digest did not count: all its rows are new facts
		nf, err := readFacts(ctx, tx, digest)
		if err != nil {
			return err
		}
		if err := s.applyDigestFactsTo(ctx, tx, b, digest, newFacts(), nf); err != nil {
			return err
		}
	}
	if err := refreshImageSummary(ctx, tx, digest); err != nil {
		return err
	}
	if err := refreshImageClassCells(ctx, tx, digest); err != nil {
		return err
	}
	var seenVulns []string // the CVEs whose dates may change (nil: all, the digest did not count before)
	if okBefore == 1 {
		seenVulns = []string{}
		for v := range b.imgVulns[digest] {
			seenVulns = append(seenVulns, v)
		}
	}
	if err := s.refreshSeenDigest(ctx, tx, digest, seenVulns); err != nil {
		return err
	}
	hl, err := rollupHostsOfDigest(ctx, tx, digest)
	for _, h := range hl {
		hosts[h] = true
	}
	return err
}

// recordRefProven stores that a scan of the digest through ref succeeded.
func recordRefProven(ctx context.Context, tx *sql.Tx, digest, ref, at string) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO image_ref_scans(digest,ref,ok,error,scanned_at,retry_at) VALUES (?1,?2,1,'',?3,0)
		 ON CONFLICT(digest,ref) DO UPDATE SET ok=1, error='', scanned_at=excluded.scanned_at, retry_at=0`,
		digest, ref, at)
	if err != nil {
		return err
	}
	// a deployment that used this reference counts, also one that ended before the first scan
	_, err = tx.ExecContext(ctx, `UPDATE container_deploy SET proven=1 WHERE proven=0
 AND digest_id=(SELECT id FROM hist_digests WHERE digest=?1) AND scan_ref=?2`, digest, ref)
	return err
}

// refOKCond is the SQL condition on a row of containers (named containers) for ref_ok=1: it has a
// scan reference, and one of the references of its host for the digest has a successful scan
// (image_ref_scans.ok=1), or the reference is a package-list scan of the host itself. The results
// of a digest are stored once; a reference that another tenant chose proves nothing for this host.
// Migration 0175 holds the same condition.
const refOKCond = `scan_ref<>'' AND (scan_ref LIKE 'local-image/%'
 OR EXISTS(SELECT 1 FROM containers o JOIN image_ref_scans r ON r.digest=o.image_digest AND r.ref=o.scan_ref AND r.ok=1
           WHERE o.image_digest=containers.image_digest AND o.host=containers.host)
 OR EXISTS(SELECT 1 FROM containers o JOIN image_ref_scans r ON r.digest=o.registry_digest AND r.ref=o.registry_ref AND r.ok=1
           WHERE o.registry_digest=containers.image_digest AND o.host=containers.host))`

// markRefOK sets containers.ref_ok after the containers were written (they start at 0), and
// marks the open deployments of the proven containers.
func markRefOK(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, `UPDATE containers SET ref_ok=1 WHERE ref_ok=0 AND `+refOKCond); err != nil {
		return err
	}
	return markDeploysProven(ctx, tx, "")
}

// markDeploysProven sets container_deploy.proven on the open deployments whose container has
// ref_ok=1, for one digest ("" = all).
func markDeploysProven(ctx context.Context, tx *sql.Tx, digest string) error {
	_, err := tx.ExecContext(ctx, `UPDATE container_deploy SET proven=1 WHERE proven=0 AND to_at IS NULL
 AND (?1='' OR digest_id=(SELECT id FROM hist_digests WHERE digest=?1))
 AND EXISTS(SELECT 1 FROM containers c JOIN hist_hosts h ON h.name=c.host JOIN hist_digests g ON g.digest=c.image_digest
   WHERE c.ref_ok=1 AND h.id=container_deploy.host_id AND c.name=container_deploy.container AND g.id=container_deploy.digest_id)`, digest)
	return err
}

// flipRefOK sets ref_ok on the containers of the digest that a new proof covers and returns
// them as edges (host, tenant, number of containers that start to count).
func (b *aggBatch) flipRefOK(ctx context.Context, digest string) ([]edge, error) {
	hs, err := queryAllTx(ctx, b.tx, `UPDATE containers SET ref_ok=1 WHERE ref_ok=0 AND image_digest=?1 AND `+refOKCond+` RETURNING host`,
		func(r *sql.Rows, h *string) error { return r.Scan(h) }, digest)
	if err != nil || len(hs) == 0 {
		return nil, err
	}
	m := map[string]int64{}
	for _, h := range hs {
		m[h]++
	}
	es := make([]edge, 0, len(m))
	for h, n := range m {
		e := edge{host: h, m: n}
		if err := b.tx.QueryRowContext(ctx, `SELECT COALESCE(tenant_id,'') FROM hosts WHERE name=?1`, h).Scan(&e.tenant); err != nil {
			return nil, err
		}
		if e.hid, err = b.hid(ctx, h); err != nil {
			return nil, err
		}
		es = append(es, e)
	}
	slices.SortFunc(es, func(a, c edge) int { return strings.Compare(a.host, c.host) })
	return es, markDeploysProven(ctx, b.tx, digest)
}

// applyDigestFacts moves the summary from the old to the new facts of a digest:
// the delta goes to every host that runs it, digest_counts is rewritten.
func (s *Store) applyDigestFacts(ctx context.Context, tx *sql.Tx, digest string, oldFacts, newFacts *digestFacts) error {
	b := s.newBatch(tx)
	if err := s.applyDigestFactsTo(ctx, tx, b, digest, oldFacts, newFacts); err != nil {
		return err
	}
	return b.flush(ctx)
}

// applyDigestFactsTo is applyDigestFacts that leaves the deltas in b.
func (s *Store) applyDigestFactsTo(ctx context.Context, tx *sql.Tx, b *aggBatch, digest string, oldFacts, newFacts *digestFacts) error {
	d := diffFacts(oldFacts, newFacts)
	if len(d.counts) > 0 {
		if err := replaceDigestCounts(ctx, tx, digest, newFacts); err != nil {
			return err
		}
	}
	return b.addDigestDelta(ctx, digest, d)
}

// imageRow is the part of an image finding row that is not its key.
type imageRow struct {
	severity, fixed, status, title, url, av, pr, ui, impact, vexStatus, vexStatement, vexSource, vexURL string
	remote                                                                                              int
	eco, path, waiting                                                                                  string
}

type imageKey struct{ vuln, pkg, installed string }

// diffImageFindings makes the image_findings rows of the digest equal fs and
// returns how many rows it inserted, updated or deleted. Unchanged rows are not
// written (they keep their rowid). Of a duplicate key in fs one row is kept, see
// preferUnlowered.
func diffImageFindings(ctx context.Context, tx *sql.Tx, b *aggBatch, digest string, fs []Finding) (int, *digestFacts, error) {
	rows, err := tx.QueryContext(ctx, `SELECT vuln_id,pkg,installed,severity,fixed_version,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,vex_status,vex_statement,vex_source,vex_url,kev,ecosystem,path,waiting_fix
FROM image_findings WHERE digest=?1`, digest)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	old := map[imageKey]imageRow{}
	oldKEV := map[imageKey]int{}
	kevCache := map[string]int{}
	kevOf := func(vuln string) (int, error) {
		if v, ok := kevCache[vuln]; ok {
			return v, nil
		}
		var v int
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM kev WHERE cve=?1)`, vuln).Scan(&v)
		kevCache[vuln] = v
		return v, err
	}
	delta := newFacts() // facts of the rows after minus before
	for rows.Next() {
		var k imageKey
		var r imageRow
		var kv int
		if err := rows.Scan(&k.vuln, &k.pkg, &k.installed, &r.severity, &r.fixed, &r.status, &r.title, &r.url, &r.av, &r.pr, &r.ui, &r.impact, &r.remote,
			&r.vexStatus, &r.vexStatement, &r.vexSource, &r.vexURL, &kv, &r.eco, &r.path, &r.waiting); err != nil {
			_ = rows.Close()
			return 0, nil, err
		}
		old[k] = r
		oldKEV[k] = kv
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return 0, nil, err
	}
	_ = rows.Close()
	ins, err := tx.PrepareContext(ctx, `INSERT INTO image_findings(digest,pkg,installed,vuln_id,severity,fixed_version,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,vex_status,vex_statement,vex_source,vex_url,kev,ecosystem,path,waiting_fix)
VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,EXISTS(SELECT 1 FROM kev WHERE cve=?4),?19,?20,?21)`)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = ins.Close() }() // the transaction reports the outcome
	upd, err := tx.PrepareContext(ctx, `UPDATE image_findings SET severity=?4,fixed_version=?5,status=?6,title=?7,url=?8,attack_vector=?9,priv_required=?10,user_interaction=?11,impact=?12,remote_unauth=?13,vex_status=?14,vex_statement=?15,vex_source=?16,vex_url=?17,ecosystem=?19,path=?20,waiting_fix=?21,kev=?22
WHERE digest=?1 AND vuln_id=?2 AND pkg=?3 AND installed=?18`)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = upd.Close() }() // the transaction reports the outcome
	fs = preferUnlowered(fs)
	seen := make(map[imageKey]bool, len(fs))
	changed := 0
	// in primary key order the inserts append to the key index and cluster in the
	// vuln_id index (a stable sort keeps the first of duplicate keys first)
	if len(old) == 0 { // a rescan inserts few rows: only a first scan is worth the sort
		fs = slices.Clone(fs)
		slices.SortStableFunc(fs, func(a, b Finding) int {
			if c := strings.Compare(a.VulnID, b.VulnID); c != 0 {
				return c
			}
			if c := strings.Compare(a.Pkg, b.Pkg); c != 0 {
				return c
			}
			return strings.Compare(a.Installed, b.Installed)
		})
	}
	for _, f := range fs {
		f = f.withDefaults()
		if f.Ecosystem == "" {
			f.Ecosystem = EcoOS
		}
		k := imageKey{f.VulnID, f.Pkg, f.Installed}
		if seen[k] {
			continue
		}
		seen[k] = true
		rem := 0
		if f.RemoteUnauth {
			rem = 1
		}
		nr := imageRow{f.Severity, f.FixedVersion, f.Status, f.Title, f.URL, f.AttackVector, f.PrivRequired, f.UserInteraction, f.Impact,
			vexStatusOrEmpty(f.VexStatus), CleanVexStatement(f.VexStatement), CleanVexSource(f.VexSource), CleanVexURL(f.VexURL), rem, f.Ecosystem, f.Path, f.WaitingFix}
		o, exists := old[k]
		switch {
		case !exists:
			b.collectSearchTerms(f)
			changed++
			b.touchImageVuln(digest, k.vuln)
			kv, err := kevOf(k.vuln)
			if err != nil {
				return 0, nil, err
			}
			addRowFact(delta, k.vuln, nr, 1, kv)
			if _, err := ins.ExecContext(ctx, digest, f.Pkg, f.Installed, f.VulnID, f.Severity, f.FixedVersion, f.Status, f.Title, f.URL,
				f.AttackVector, f.PrivRequired, f.UserInteraction, f.Impact, f.RemoteUnauth, nr.vexStatus, nr.vexStatement, nr.vexSource, nr.vexURL, f.Ecosystem, f.Path, f.WaitingFix); err != nil {
				return 0, nil, err
			}
		case o != nr:
			if o.title != nr.title {
				b.collectSearchTerms(f)
			}
			changed++
			b.touchImageVuln(digest, k.vuln)
			addRowFact(delta, k.vuln, o, -1, oldKEV[k])
			// the stored flag is kept up to date for rows without a fix only: read it again when a fix goes away
			kv := oldKEV[k]
			if nr.fixed == "" && o.fixed != "" {
				var err error
				if kv, err = kevOf(k.vuln); err != nil {
					return 0, nil, err
				}
			}
			addRowFact(delta, k.vuln, nr, 1, kv)
			if _, err := upd.ExecContext(ctx, digest, f.VulnID, f.Pkg, f.Severity, f.FixedVersion, f.Status, f.Title, f.URL,
				f.AttackVector, f.PrivRequired, f.UserInteraction, f.Impact, f.RemoteUnauth, nr.vexStatus, nr.vexStatement, nr.vexSource, nr.vexURL, f.Installed, f.Ecosystem, f.Path, f.WaitingFix, kv); err != nil {
				return 0, nil, err
			}
		}
	}
	del, err := tx.PrepareContext(ctx, `DELETE FROM image_findings WHERE digest=?1 AND vuln_id=?2 AND pkg=?3 AND installed=?4`)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = del.Close() }() // the transaction reports the outcome
	for k := range old {
		if !seen[k] {
			changed++
			b.touchImageVuln(digest, k.vuln)
			addRowFact(delta, k.vuln, old[k], -1, oldKEV[k])
			if _, err := del.ExecContext(ctx, digest, k.vuln, k.pkg, k.installed); err != nil {
				return 0, nil, err
			}
		}
	}
	return changed, delta, nil
}

// preferUnlowered reorders nothing but replaces, for a key (CVE, package, version) that occurs
// more than once (one Go stdlib in several binaries), a first occurrence that carries a lowering
// VEX status by one that does not: a statement about one component must not cover another.
func preferUnlowered(fs []Finding) []Finding {
	lowering := func(f Finding) bool { return f.VexStatus == VexNotAffected || f.VexStatus == VexFixed }
	first := make(map[imageKey]int, len(fs))
	out := make([]Finding, 0, len(fs))
	for _, f := range fs {
		k := imageKey{f.VulnID, f.Pkg, f.Installed}
		i, ok := first[k]
		if !ok {
			first[k] = len(out)
			out = append(out, f)
		} else if lowering(out[i]) && !lowering(f) {
			out[i] = f
		}
	}
	return out
}

// SaveImageScanFailure records a failed attempt. The image then counts as not
// scanned until a later attempt succeeds; old findings are not shown.
func (s *Store) SaveImageScanFailure(ctx context.Context, digest, ref, msg string) error {
	if len(msg) > 300 {
		msg = strings.ToValidUTF8(msg[:300], "?")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	okBefore, err := imageScanOK(ctx, tx, digest)
	if err != nil {
		return err
	}
	if okBefore == 1 {
		// The failing reference is one host's choice (the repository is untrusted
		// input). It must not blank a good result that another reference produced.
		var okRef string
		if err := tx.QueryRowContext(ctx, `SELECT ref FROM image_scans WHERE digest=?1`, digest).Scan(&okRef); err != nil {
			return err
		}
		if okRef != ref {
			return nil
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO image_scans(digest,ref,db_version,scanned_at,ok,error) VALUES (?,?,'',?,0,?)
		 ON CONFLICT(digest) DO UPDATE SET ref=excluded.ref, scanned_at=excluded.scanned_at, ok=0, error=excluded.error`,
		digest, ref, s.ts(), msg); err != nil {
		return err
	}
	s.upstream.changed(digest)
	hs, err := s.histTouchDigest(ctx, tx, digest, ref, s.histNow(), false) // patch history dimension
	if err != nil {
		return err
	}
	if err := s.histOnImageScanFailure(ctx, tx, hs.ID, s.histNow()); err != nil { // patch history hook
		return err
	}
	if okBefore == 1 { // the old findings are not shown any more: the digest stops contributing
		oldFacts, err := readFacts(ctx, tx, digest)
		if err != nil {
			return err
		}
		if err := s.applyDigestFacts(ctx, tx, digest, oldFacts, newFacts()); err != nil {
			return err
		}
		if err := s.refreshSeenDigest(ctx, tx, digest, nil); err != nil { // its container findings are gone
			return err
		}
	}
	if err := s.refreshRollupsOfDigest(ctx, tx, digest); err != nil {
		return err
	}
	return tx.Commit()
}

// PruneImages removes scans of digests no container uses any more.
func (s *Store) PruneImages(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM image_scans WHERE digest NOT IN (SELECT image_digest FROM containers WHERE scan_ref<>'' UNION SELECT registry_digest FROM containers WHERE registry_digest<>'')`)
	if err != nil {
		return err
	}
	// Per-reference records go with their digest. A failure record also goes when no
	// container names the reference any more (a host can name many bogus ones); a
	// proof stays while a container uses the digest.
	if _, err = s.db.ExecContext(ctx, `DELETE FROM image_ref_scans WHERE digest NOT IN (SELECT image_digest FROM containers WHERE scan_ref<>'' UNION SELECT registry_digest FROM containers WHERE registry_digest<>'')
  OR (ok=0 AND NOT EXISTS(SELECT 1 FROM (`+imageRefUnion+`) u WHERE u.image_digest=image_ref_scans.digest AND u.scan_ref=image_ref_scans.ref))`); err != nil {
		return err
	}
	// Package lists of locally built images: older versions wrote them, current versions only remove them.
	if _, err = s.db.ExecContext(ctx, `DELETE FROM local_image_pkgs WHERE digest NOT IN (SELECT image_digest FROM containers WHERE scan_ref<>'')`); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, `DELETE FROM funnel_images WHERE digest NOT IN (SELECT digest FROM image_scans)`); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, `DELETE FROM digest_act WHERE digest NOT IN (SELECT digest FROM image_scans)`); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, `DELETE FROM digest_act_cve WHERE digest NOT IN (SELECT digest FROM image_scans)`); err != nil {
		return err
	}
	if _, err = s.db.ExecContext(ctx, `DELETE FROM digest_counts WHERE digest NOT IN (SELECT digest FROM image_scans)`); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM image_summary WHERE digest NOT IN (SELECT digest FROM image_scans)`)
	return err
}

// containerViews returns the containers of a host with their scan results.
func (s *Store) containerViews(ctx context.Context, host string) ([]ContainerView, error) {
	type row struct {
		ContainerView
		ok     int
		errmsg string
		limits string
		source string
	}
	rows, err := queryAll(ctx, s.db, `
SELECT c.name,c.image_ref,c.image_digest,c.compose_project,c.state,c.scan_ref,c.skip_reason,
  `+ctrScanOK+`, `+ctrScanErr+`, COALESCE(s.rejected,0), COALESCE(s.limits,''), COALESCE(s.source,'')
FROM containers c `+ctrScanJoin+`
WHERE c.host=? ORDER BY c.name`,
		func(r *sql.Rows, v *row) error {
			c := &v.Container
			return r.Scan(&c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ScanRef, &c.SkipReason,
				&v.ok, &v.errmsg, &v.Rejected, &v.limits, &v.source)
		}, host)
	if err != nil {
		return nil, err
	}
	out := make([]ContainerView, 0, len(rows))
	cur, err := s.currentImageAssessments(ctx, AllScope, host) // the caller has checked the host
	if err != nil {
		return nil, err
	}
	type cacheKey struct{ digest, repo string }
	cache := map[cacheKey]ContainerView{} // per digest and repository: findings are shared by containers
	for _, r := range rows {
		v := r.ContainerView
		v.Repo = ImageRepoOfScanRef(v.ScanRef)
		v.Source = r.source
		v.Proxy = images.ProxyPrefix(v.ImageRef, v.ScanRef)
		v.Scan, v.Reason, v.Limits = imageScanState(v.SkipReason, v.ScanRef, r.ok, r.limits, r.errmsg)
		if v.Scan == ImageScanned || v.Scan == ImageLimited {
			k := cacheKey{v.ImageDigest, v.Repo}
			if c, ok := cache[k]; ok {
				v.Severities, v.Total, v.Now, v.Findings, v.Assessed, v.AssessedTotal = c.Severities, c.Total, c.Now, c.Findings, c.Assessed, c.AssessedTotal
			} else {
				if err := s.loadImageFindings(ctx, host, &v, cur); err != nil {
					return nil, err
				}
				cache[k] = v
			}
		}
		out = append(out, v)
	}
	return out, nil
}

// loadImageFindings fills the findings of the container's digest. Findings with
// a current, unexpired not_affected assessment of (host, repository, CVE) go to
// Assessed and are left out of every open count; cur are the host's current
// image assessments.
func (s *Store) loadImageFindings(ctx context.Context, host string, v *ContainerView, cur map[[3]string]*Assessment) error {
	now := s.nowStr()
	open := ` AND NOT ` + imageAssessedSQL("?2", "?3", "i.vuln_id", "?4")
	// without a current not_affected assessment of this host and repository the
	// open condition holds for every row and nothing is assessed: skip the
	// per-row assessment lookups (the always true condition keeps the parameters used)
	assessable := false
	for k, a := range cur {
		if k[0] == host && k[1] == v.Repo && a.Active {
			assessable = true
			break
		}
	}
	if v.Repo == "" || !assessable {
		open = ` AND ?2 IS NOT NULL AND ?3 IS NOT NULL AND ?4 IS NOT NULL`
	}
	type sevCount struct {
		sev string
		n   int
	}
	counts, err := queryAll(ctx, s.db, `SELECT severity, COUNT(*) FROM image_findings i WHERE digest=?1`+open+` GROUP BY severity`,
		func(r *sql.Rows, c *sevCount) error { return r.Scan(&c.sev, &c.n) }, v.ImageDigest, host, v.Repo, now)
	if err != nil {
		return err
	}
	for _, c := range counts {
		v.Total += c.n
		v.Severities.Add(c.sev, c.n)
	}
	// The "now" count needs the tier of every row, not only the shown ones: the stored tier rank
	// counts them in SQL (the maintainer VEX lowering comes on top of it, it is not stored). The rows
	// that VEX lowers are few; only they are looked at one by one, for a human assessment that
	// overrides the statement.
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_findings i WHERE digest=?1 AND tier_rank=0 AND NOT `+s.vexLoweredSQL("i.")+open,
		v.ImageDigest, host, v.Repo, now).Scan(&v.Now); err != nil {
		return err
	}
	if s.vexOn && v.Repo != "" {
		lowered, err := queryAll(ctx, s.db, `SELECT vuln_id FROM image_findings i WHERE digest=?1 AND tier_rank=0 AND `+s.vexLoweredSQL("i.")+open,
			func(r *sql.Rows, id *string) error { return r.Scan(id) }, v.ImageDigest, host, v.Repo, now)
		if err != nil {
			return err
		}
		for _, id := range lowered {
			if vexOverridden(cur[[3]string{host, v.Repo, id}]) {
				v.Now++
			}
		}
	}
	list := func(cond string, limit int) ([]ImageFinding, error) {
		fs, err := queryAll(ctx, s.db, `SELECT pkg,installed,vuln_id,severity,fixed_version,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,vex_status,vex_statement,vex_source,vex_url,kev,`+s.vexLoweredSQL("i.")+`
FROM image_findings i WHERE digest=?1`+cond+`
ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END,
 (fixed_version='') DESC, pkg, vuln_id LIMIT ?5`,
			func(r *sql.Rows, f *ImageFinding) error {
				var vs, vt, vsrc, vu string
				var low bool
				if err := r.Scan(&f.Pkg, &f.Installed, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
					&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &vs, &vt, &vsrc, &vu, &f.KEV, &low); err != nil {
					return err
				}
				f.Vex = vexOf(vs, vt, vsrc, vu, low)
				return nil
			}, v.ImageDigest, host, v.Repo, now, limit)
		for i := range fs {
			if v.Repo != "" {
				fs[i].Assessment = cur[[3]string{host, v.Repo, fs[i].VulnID}]
				if fs[i].Vex != nil && vexOverridden(fs[i].Assessment) {
					fs[i].Vex.Lowered = false
				}
			}
		}
		return fs, err
	}
	if v.Findings, err = list(open, MaxImageFindingsShown); err != nil {
		return err
	}
	if v.Repo == "" || !assessable {
		return nil // not assessable: nothing is lowered
	}
	if err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_findings i WHERE digest=?1 AND `+imageAssessedSQL("?2", "?3", "i.vuln_id", "?4"),
		v.ImageDigest, host, v.Repo, now).Scan(&v.AssessedTotal); err != nil || v.AssessedTotal == 0 {
		return err
	}
	v.Assessed, err = list(` AND `+imageAssessedSQL("?2", "?3", "i.vuln_id", "?4"), MaxImageFindingsShown)
	return err
}
