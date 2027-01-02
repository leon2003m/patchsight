package store

// Contextual assessment of container image findings and bulk assessment
// (docs/ASSESSMENT.md, part 3). An image assessment is keyed by (host, image
// repository, CVE); the repository is derived from containers.scan_ref, so the
// assessment covers that CVE in every digest of the repository on that host and
// survives an image update while the CVE is still present.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// MaxBulkTargets is how many (host, image) targets one bulk assessment takes.
const MaxBulkTargets = 200

var imageRepoRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,299}$`)

// validImageRepo: a registry/repo without tag and digest. A colon is only valid
// before the last slash (a registry port).
func validImageRepo(r string) bool {
	if !imageRepoRe.MatchString(r) {
		return false
	}
	return !strings.Contains(r, ":") || strings.LastIndex(r, ":") < strings.LastIndex(r, "/")
}

// ImageRepoOfScanRef is the assessment key of a container: the repository part
// of its scan_ref ("registry/repo@sha256:hex"), the only place it is derived in
// Go. "" means the container cannot be assessed (no scan_ref, no digest, an
// unparseable or odd reference): its findings stay open, never lowered.
func ImageRepoOfScanRef(scanRef string) string {
	i := strings.Index(scanRef, "@")
	if i < 1 || !strings.HasPrefix(scanRef[i+1:], "sha256:") {
		return ""
	}
	if r := scanRef[:i]; validImageRepo(r) {
		return r
	}
	return ""
}

// containerRepoSQL is ImageRepoOfScanRef in SQL for the containers row alias:
// the text before the first "@" when a sha256 digest follows, else ”. It does
// not check the characters; only valid repositories can hold an assessment, so
// a row with an odd repository never matches one and stays open.
//
//nolint:unparam // alias is part of the contract: the expression works for any alias of the containers table
func containerRepoSQL(alias string) string {
	c := alias + ".scan_ref"
	return `(CASE WHEN instr(` + c + `,'@')>1 AND substr(` + c + `,instr(` + c + `,'@')+1,7)='sha256:' THEN substr(` + c + `,1,instr(` + c + `,'@')-1) ELSE '' END)`
}

// imageAssessedSQL is "a current, unexpired not_affected assessment exists for
// this image finding" with the host, repository and CVE given as SQL
// expressions and now as a bound parameter (for example "?3"). An empty
// repository never matches.
func imageAssessedSQL(host, repo, vuln, now string) string {
	return `EXISTS (SELECT 1 FROM assessments a WHERE a.host=` + host + ` AND a.image<>'' AND a.image=` + repo + ` AND a.vuln_id=` + vuln + ` AND a.state='not_affected' AND a.expires_at>` + now + `
 AND a.id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id))`
}

// imageAssessedCounts counts, per host and severity, the image findings of the
// host's scanned containers that have a current not_affected assessment (one per
// container and finding), with nowStr() as ?1. It starts from the few
// assessments, so the open counts are "all minus these" without testing every
// container finding.
const imageAssessedCounts = `SELECT c.host AS host, f.severity AS severity, COUNT(*) AS n FROM (` + currentImageNotAffected1 + `)
 JOIN containers c ON c.host=ni_host AND ` + `(CASE WHEN instr(c.scan_ref,'@')>1 AND substr(c.scan_ref,instr(c.scan_ref,'@')+1,7)='sha256:' THEN substr(c.scan_ref,1,instr(c.scan_ref,'@')-1) ELSE '' END)` + `=ni_image AND c.ref_ok=1
 JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
 CROSS JOIN image_findings f ON f.digest=c.image_digest AND f.vuln_id=ni_vuln
 GROUP BY c.host, f.severity`

// assessSkip names assessments, as {image, CVE}, that a fact change must not
// reopen because they are being saved right now.
type assessSkip map[[2]string]bool

func newBatchID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// findingPresentTx: the CVE is a current finding of host: a package finding
// (image "") or a finding of a scanned digest that a container of the host with
// that repository runs now.
func findingPresentTx(ctx context.Context, tx *sql.Tx, host, image, vuln string) (bool, error) {
	var n int
	var err error
	if image == "" {
		err = tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM findings WHERE host=?1 AND vuln_id=?2 AND host IN (SELECT name FROM hosts)`, host, vuln).Scan(&n)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM containers c
 JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
 WHERE c.host=?1 AND c.ref_ok=1 AND `+containerRepoSQL("c")+`=?2 AND i.vuln_id=?3 AND c.host IN (SELECT name FROM hosts)`,
			host, image, vuln).Scan(&n)
	}
	return n > 0, err
}

// AssessTarget is one (host, image) pair of a bulk assessment; Image "" is the
// host's package findings.
type AssessTarget struct{ Host, Image string }

// AssessBulkScoped saves one assessment of in.VulnID on every target in ONE
// transaction: all or nothing. in carries the common fields (state,
// justification, note, expiry, facts); in.Host and in.Image are ignored. Every
// target goes through the same checks as AssessScoped (validation, host in sc,
// the CVE a current finding of the target); the first failing target fails the
// whole call and nothing is written. At most MaxBulkTargets targets; duplicates
// count once. The events carry one batch id, so the chat shows one message.
func (s *Store) AssessBulkScoped(ctx context.Context, sc Scope, actor string, in AssessInput, targets []AssessTarget) ([]Assessment, error) {
	if actor == "" {
		return nil, invalid("no actor")
	}
	var uniq []AssessTarget
	for _, t := range targets {
		if !slices.Contains(uniq, t) {
			uniq = append(uniq, t)
		}
	}
	if len(uniq) == 0 {
		return nil, invalid("no target selected; tick at least one host or image, then save again")
	}
	if len(uniq) > MaxBulkTargets {
		return nil, invalid(fmt.Sprintf("more than %d targets in one request", MaxBulkTargets))
	}
	norm := make([]AssessInput, len(uniq))
	skip := map[string]assessSkip{}
	for i, t := range uniq {
		c := in
		c.Host, c.Image = t.Host, t.Image
		var err error
		if norm[i], err = normalizeAssess(c); err != nil {
			return nil, err
		}
		if skip[t.Host] == nil {
			skip[t.Host] = assessSkip{}
		}
		skip[t.Host][[2]string{norm[i].Image, norm[i].VulnID}] = true
	}
	expires, err := s.expiryFor(in.ExpiryDays)
	if err != nil {
		return nil, err
	}
	batch, err := newBatchID()
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	out := make([]Assessment, 0, len(norm))
	for _, n := range norm {
		a, err := s.assessTx(ctx, tx, sc, actor, n, expires, batch, skip[n.Host])
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	hosts := map[string]bool{}
	for _, n := range norm {
		hosts[n.Host] = true
	}
	for h := range hosts {
		if err := s.refreshRollups(ctx, tx, []string{h}, rollupAssess); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// ImageFindingRow is one finding of a CVE in one container of a host.
type ImageFindingRow struct {
	Container, ImageRef, Digest string
	ImageFinding
}

// currentImageAssessments returns the current image assessments in sc by
// {host, image, CVE}, optionally of one host only ("" = all hosts in sc).
func (s *Store) currentImageAssessments(ctx context.Context, sc Scope, host string) (map[[3]string]*Assessment, error) {
	now := s.nowStr()
	as, err := queryAll(ctx, s.q(), `SELECT `+assessCols+` FROM assessments a WHERE a.image<>'' AND (?2='' OR a.host=?2)
 AND id=(SELECT MAX(x.id) FROM assessments x WHERE x.host=a.host AND x.image=a.image AND x.vuln_id=a.vuln_id)
 AND `+hostScopeSQL("a.host", "?1"),
		func(r *sql.Rows, a *Assessment) error { return scanAssessment(r, a, now) }, sc.json(), host)
	if err != nil {
		return nil, err
	}
	out := make(map[[3]string]*Assessment, len(as))
	for i := range as {
		out[[3]string{as[i].Host, as[i].Image, as[i].VulnID}] = &as[i]
	}
	return out, nil
}

// imageFindingRows reads the findings of vuln in the containers of host running
// repo (the digests they run now).
func (s *Store) imageFindingRows(ctx context.Context, sc Scope, host, repo, vuln string) ([]ImageFindingRow, error) {
	return queryAll(ctx, s.q(), `SELECT c.name,c.image_ref,c.image_digest,i.pkg,i.installed,i.vuln_id,i.severity,i.fixed_version,i.status,i.title,i.url,
 i.attack_vector,i.priv_required,i.user_interaction,i.impact,i.remote_unauth
FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
WHERE c.host=?1 AND c.ref_ok=1 AND `+containerRepoSQL("c")+`=?2 AND i.vuln_id=?3 AND `+hostScopeSQL("c.host", "?4")+`
ORDER BY c.name, i.pkg, i.installed`,
		func(r *sql.Rows, f *ImageFindingRow) error {
			return r.Scan(&f.Container, &f.ImageRef, &f.Digest, &f.Pkg, &f.Installed, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
				&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth)
		}, host, repo, vuln, sc.json())
}

// BulkTarget is one row of the bulk assessment page.
type BulkTarget struct {
	Host string
	// Image is "" for the host's package findings, else the image repository.
	Image string
	// Severity is the worst severity of the CVE on this target; Detail is a short
	// untrusted text (packages, or containers).
	Severity string
	Detail   string
	Current  *Assessment
	Facts    []Fact
}

// BulkView is everything the bulk assessment page shows for one CVE.
type BulkView struct {
	VulnID  string
	Targets []BulkTarget
	// Truncated: more targets exist than MaxBulkTargets; the page lists the
	// first ones (assess the rest in another round).
	Truncated bool
	// FactKeys are the distinct fact keys of the listed hosts, for "rely on".
	FactKeys []string
}

var sevNames = [...]string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

type bulkRow struct {
	host, image string
	rank        int
	detail      string
}

// BulkViewScoped lists every target in sc where the CVE is a current finding:
// (host, package findings) and (host, image repository). Everything is
// filtered by sc in SQL; targets are ordered by host, packages before images.
func (s *Store) BulkViewScoped(ctx context.Context, sc Scope, vuln string) (BulkView, error) {
	v := BulkView{VulnID: vuln}
	if vuln == "" || utf8.RuneCountInString(vuln) > maxVulnIDRunes {
		return v, nil
	}
	// the host groups of the CVE through finding_groups_vulnid (the findings table
	// has no index that leads with vuln_id); the package names are the binaries of
	// the groups
	grp, err := queryAll(ctx, s.q(), `SELECT g.host, CASE g.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, g.binaries
 FROM finding_groups g INDEXED BY finding_groups_vulnid WHERE g.vuln_id=?1 AND `+hostScopeSQL("g.host", "?2")+` ORDER BY g.host`,
		func(r *sql.Rows, t *bulkRow) error { return r.Scan(&t.host, &t.rank, &t.detail) }, vuln, sc.json())
	if err != nil {
		return v, err
	}
	var pk []bulkRow
	for i := 0; i < len(grp); {
		j, rank := i, 4
		pkgs := map[string]bool{}
		for ; j < len(grp) && grp[j].host == grp[i].host; j++ {
			rank = min(rank, grp[j].rank)
			for _, p := range strings.Split(grp[j].detail, "\n") {
				pkgs[p] = true
			}
		}
		names := make([]string, 0, len(pkgs))
		for p := range pkgs {
			names = append(names, p)
		}
		slices.Sort(names)
		pk = append(pk, bulkRow{host: grp[i].host, rank: rank, detail: "packages: " + strings.Join(names, ", ")})
		if len(pk) >= MaxBulkTargets+1 {
			break
		}
		i = j
	}
	repo := containerRepoSQL("c")
	ik, err := queryAll(ctx, s.q(), `SELECT c.host, `+repo+` AS repo, MIN(CASE i.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END),
 'containers: ' || REPLACE(GROUP_CONCAT(DISTINCT c.name), ',', ', ')
FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1 JOIN image_findings i ON i.digest=c.image_digest
WHERE i.vuln_id=?1 AND c.ref_ok=1 AND `+repo+`<>'' AND `+hostScopeSQL("c.host", "?2")+` GROUP BY c.host, repo ORDER BY c.host, repo LIMIT ?3`,
		func(r *sql.Rows, t *bulkRow) error { return r.Scan(&t.host, &t.image, &t.rank, &t.detail) }, vuln, sc.json(), MaxBulkTargets+1)
	if err != nil {
		return v, err
	}
	for _, t := range append(pk, ik...) {
		if t.image != "" && !validImageRepo(t.image) {
			continue // cannot hold an assessment: stays open, not offered
		}
		v.Targets = append(v.Targets, BulkTarget{Host: t.host, Image: t.image, Severity: sevNames[min(max(t.rank, 0), 4)], Detail: t.detail})
	}
	slices.SortStableFunc(v.Targets, func(a, b BulkTarget) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return strings.Compare(a.Image, b.Image)
	})
	if len(v.Targets) > MaxBulkTargets {
		v.Targets, v.Truncated = v.Targets[:MaxBulkTargets], true
	}
	cur, err := s.currentAssessments(ctx, sc)
	if err != nil {
		return v, err
	}
	curImg, err := s.currentImageAssessments(ctx, sc, "")
	if err != nil {
		return v, err
	}
	factsOf := map[string][]Fact{}
	keys := map[string]bool{}
	for i := range v.Targets {
		t := &v.Targets[i]
		if t.Image == "" {
			t.Current = cur[[2]string{t.Host, vuln}]
		} else {
			t.Current = curImg[[3]string{t.Host, t.Image, vuln}]
		}
		fs, ok := factsOf[t.Host]
		if !ok {
			if fs, err = s.HostFactsScoped(ctx, sc, t.Host); err != nil {
				return v, err
			}
			factsOf[t.Host] = fs
		}
		t.Facts = fs
		for _, f := range fs {
			keys[f.Key] = true
		}
	}
	for k := range keys {
		v.FactKeys = append(v.FactKeys, k)
	}
	slices.Sort(v.FactKeys)
	return v, nil
}
