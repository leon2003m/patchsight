package store

import (
	"context"
	"database/sql"
	"strings"
)

// The SLA clock for container image findings (docs/CONFIG.md, [sla]). The rules are the ones of the
// host findings (sla.go), applied to the open image lives (image_life, one per image digest, CVE and
// package). Image findings are reported apart from host findings: one image that runs in ten
// containers is one finding, because one new image fixes it.
//
//   - Only digests that an open container deployment runs in the scope count. A retired digest is not
//     measured.
//   - The clock start is the later of fix_at (the scan that first showed a fixed version) and tier_at,
//     and for a CVE on KEV the time the KEV interval opened, like for hosts.
//   - An assessment of an image (host, image repository, CVE) is valid on its host. A finding is exempt
//     only while every host that runs the digest has a current not_affected assessment of it. When the
//     last one expires, the clock restarts at the latest expiry time.
//   - A finding with no fix is never overdue.
//
// Speed: the count comes from the index il_sla like for hosts; the exceptions (KEV, assessed) are
// computed in full.

// slaLim is the limit in seconds (?4, ?5, ?6) of the SLA tier class in the SQL expression cls.
func slaLim(cls string) string {
	return `CASE ` + cls + ` WHEN 0 THEN ?4 WHEN 1 THEN ?5 ELSE ?6 END`
}

// slaImageDigests is the CTE dd: the digests that an open container deployment runs on a host in scope.
// It is materialized once, so the scope test of every life is a lookup in this small set.
func slaImageDigests(sc Scope) string {
	return `dd AS MATERIALIZED (SELECT DISTINCT cd.digest_id AS id FROM container_deploy cd JOIN hist_hosts h ON h.id=cd.host_id WHERE cd.to_at IS NULL AND cd.proven=1 AND ` + slaScope(sc) + `),
`
}

// slaImagePred is slaPred for image lives: only the lives of a digest that an open deployment runs (image_life.run,
// migration 0145). The SLA indexes of the image lives hold only these lives, so a retired digest costs nothing.
const slaImagePred = slaPred + ` AND l.run=1`

// slaImageIn is the scope condition on the image life l: the digest is in dd.
const slaImageIn = `l.digest_id IN (SELECT id FROM dd)`

// slaImageInScan is slaImageIn for the KEV lookup: the "+0" keeps the planner from probing the index once for
// every digest of dd and every KEV CVE; it reads the few open lives of a KEV CVE and tests each.
const slaImageInScan = `l.digest_id+0 IN (SELECT id FROM dd)`

// slaImageExceptions is the CTE e (like slaExceptions) for image lives: the CVEs on KEV and the CVEs
// with an image assessment.
func slaImageExceptions(in, kevIn string) string {
	return `r AS MATERIALIZED (
 SELECT l.id AS id, l.digest_id AS digest_id, l.vuln_id AS vuln_id, l.sla_at AS sla_at, l.tier_rank AS tier_rank
 FROM kev k CROSS JOIN image_life l INDEXED BY il_open_vuln ON l.vuln_id=k.cve AND ` + slaImagePred + ` WHERE ` + kevIn + `
 UNION
 SELECT l.id, l.digest_id, l.vuln_id, l.sla_at, l.tier_rank
 FROM (SELECT DISTINCT image, vuln_id FROM assessments WHERE image<>'') a
 CROSS JOIN hist_digests g ON g.repo=a.image
 CROSS JOIN image_life l INDEXED BY il_digest ON l.digest_id=g.id AND l.vuln_id=a.vuln_id AND ` + slaImagePred + ` WHERE ` + in + `
),
ax AS (
 SELECT r.id AS id, COALESCE((SELECT CASE WHEN a.state='not_affected' THEN a.expires_at ELSE '' END FROM assessments a
   WHERE a.host=h.name AND a.image=g.repo AND a.vuln_id=r.vuln_id ORDER BY a.id DESC LIMIT 1),'') AS exp
 FROM r JOIN hist_digests g ON g.id=r.digest_id
 JOIN container_deploy cd ON cd.digest_id=r.digest_id AND cd.to_at IS NULL AND cd.proven=1 JOIN hist_hosts h ON h.id=cd.host_id
),
ag AS (
 SELECT id, COUNT(*) AS nd, SUM(exp>?2) AS np,
  MAX(CASE WHEN exp<>'' AND exp<=?2 THEN CAST(strftime('%s',exp) AS INTEGER) ELSE 0 END) AS rs
 FROM ax GROUP BY id
),
e AS MATERIALIZED (
 SELECT id, ncls, ?3-sla_at-(` + slaLim("ncls") + `) AS nover,
  ecls, ?3-MAX(sla_at, kev_at, rs)-(` + slaLim("ecls") + `) AS eover, nd>0 AND np=nd AS paused
 FROM (
  SELECT r.id AS id, r.sla_at AS sla_at, MIN(r.tier_rank,2) AS ncls,
   CASE WHEN r.tier_rank=0 OR r.vuln_id IN (SELECT cve FROM kev) THEN 0 ELSE MIN(r.tier_rank,2) END AS ecls,
   CASE WHEN r.vuln_id IN (SELECT cve FROM kev) THEN COALESCE((SELECT MAX(f.from_at) FROM cve_flag_history f WHERE f.vuln_id=r.vuln_id AND f.flag='kev' AND f.to_at IS NULL),0) ELSE 0 END AS kev_at,
   COALESCE(ag.nd,0) AS nd, COALESCE(ag.np,0) AS np, COALESCE(ag.rs,0) AS rs
  FROM r LEFT JOIN ag ON ag.id=r.id
 )
)`
}

// slaImageSrc is the image source of the SLA queries. digest != "" narrows it to that one digest (the
// query then needs the named value @pwdigest, see slaImageArgs).
func slaImageSrc(sc Scope, digest string) slaSrc {
	in, kevIn := slaImageIn, slaImageInScan
	if digest != "" {
		// one IN over the digest, not two: the planner then seeks the lives of this digest
		in = `l.digest_id IN (SELECT g.id FROM hist_digests g WHERE g.digest=@pwdigest AND g.id IN (SELECT id FROM dd))`
		kevIn = `l.digest_id+0 IN (SELECT g.id FROM hist_digests g WHERE g.digest=@pwdigest AND g.id IN (SELECT id FROM dd))`
	}
	idx := "il_sla"
	if digest != "" {
		idx = "il_digest" // the lives of one digest: seek by digest instead of reading every overdue life
	}
	return slaSrc{"image_life", idx, in, slaImageDigests(sc) + slaImageExceptions(in, kevIn), "g.repo", slaImagePred,
		func(key, dir string) (string, string, string) {
			if key == "where" { // the digests by repository (hd_repo), the lives of a digest by CVE (il_digest)
				return `hist_digests g INDEXED BY hd_repo CROSS JOIN image_life l INDEXED BY il_digest ON l.digest_id=g.id`, `g.repo` + dir + `, g.id` + dir + `, l.vuln_id` + dir, strings.ReplaceAll(in, "l.digest_id", "g.id") // test the digest before its lives are read
			}
			idx, col := slaWalkIndex(key, "il_k_")
			if key == "cve" { // il_open_vuln holds the digest: with a plain IN the planner skip-scans it, one probe for each digest of dd and each CVE
				return `image_life l INDEXED BY ` + idx + ` JOIN hist_digests g ON g.id=l.digest_id`, col + dir, kevIn
			}
			return `image_life l INDEXED BY ` + idx + ` JOIN hist_digests g ON g.id=l.digest_id`, col + dir, in
		}}
}

// OverdueImagesScoped returns the image findings (one per image digest, CVE and package) that are
// past the SLA limit, for the digests that run in the scope. days are the limits like OverdueScoped.
// Items is always empty: the list is OverdueListScoped.
func (s *Store) OverdueImagesScoped(ctx context.Context, sc Scope, days [SLATiers]int) (Overdue, error) {
	sc, err := s.skipParked(ctx, sc)
	if err != nil {
		return Overdue{}, err
	}
	return s.overdueCount(ctx, slaSummarySQL(slaImageSrc(sc, "")), sc, days)
}

// ImageOverdue is OverdueImagesScoped for one image digest.
func (s *Store) ImageOverdue(ctx context.Context, sc Scope, digest string, days [SLATiers]int) (Overdue, error) {
	sc, err := s.skipParked(ctx, sc)
	if err != nil {
		return Overdue{}, err
	}
	return s.overdueCount(ctx, slaSummarySQL(slaImageSrc(sc, digest)), sc, days, sql.Named("pwdigest", digest))
}

// HostOverdueImages is OverdueImagesScoped for the images that run on one host.
func (s *Store) HostOverdueImages(ctx context.Context, sc Scope, host string, days [SLATiers]int) (Overdue, error) {
	return s.OverdueImagesScoped(ctx, sc.only(host), days)
}

// HostOverdue is OverdueScoped for one host (the host findings; limit 0 = counts only).
func (s *Store) HostOverdue(ctx context.Context, sc Scope, host string, days [SLATiers]int) (Overdue, error) {
	return s.OverdueScoped(ctx, sc.only(host), days, 0)
}
