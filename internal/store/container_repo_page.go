package store

import (
	"context"
	"database/sql"
)

// useContainerRepoSQL turns the SQL page of the image groups of /containers on. false is the old path (every
// container row is read, the groups are sorted in Go): the oracle of the tests.
var useContainerRepoSQL = true

// useContainerCountsStored lets the tests switch the stored per-digest counts of the image rows off.
var useContainerCountsStored = true

// digestStoreOK reports whether the stored per-digest act-now counts (digest_act) are built and may be read.
func (s *Store) digestStoreOK(ctx context.Context) bool {
	if !useDigestActStore || s.txq != nil {
		return false
	}
	var v string
	return s.db.QueryRowContext(ctx, `SELECT COALESCE((SELECT v FROM summary_state WHERE k='funnel'),'')`).Scan(&v) == nil && v == "ok"
}

// ctrRankSQL is scanRank(imageScanState(...)) of a container row c (with ctrScanJoin) in SQL: 0 scanned,
// 1 limited, 2 pending, 3 failed, 4 missing, 5 skipped.
var ctrRankSQL = `(CASE WHEN c.skip_reason<>'' OR c.scan_ref='' THEN 5
 WHEN ` + ctrScanOK + `=1 THEN (CASE WHEN COALESCE(s.limits,'')<>'' THEN 1 ELSE 0 END)
 WHEN ` + ctrScanOK + `=0 AND substr(` + ctrScanErr + `,1,` + itoa(len(NotInRegistryPrefix)) + `)=` + sqlQuote(NotInRegistryPrefix) + ` THEN 4
 WHEN ` + ctrScanOK + `=0 THEN 3 ELSE 2 END)`

// containerRepoPage returns the image repositories of one page of /containers, in the order of f, and the number
// of all repositories that match. The grouping, the sort metric and the cut are done by SQLite (containers.image_repo
// is indexed). ok is false when the page cannot come from SQL (the sort "actnow" needs the stored counts of
// digest_act, which are built after the first full aggregate run); the caller then uses the old path.
func (s *Store) containerRepoPage(ctx context.Context, okHosts []string, sc Scope, q string, f ContainerFilter) (repos []string, total int, ok bool, err error) {
	limit := f.Limit
	if limit < 1 || limit > MaxContainerImagesPageSize {
		limit = MaxContainerImagesPage
	}
	dir := "ASC"
	if f.Desc {
		dir = "DESC"
	}
	extra, order := "", ""
	switch f.Sort {
	case "containers":
		order = "g.n " + dir + ", g.repo"
	case "hosts":
		order = "g.hc " + dir + ", g.repo"
	case "digests":
		order = "g.dc " + dir + ", g.repo"
	case "scan":
		order = "g.sc " + dir + ", g.repo"
	case "digest": // no digest: last in both directions
		order = "g.fd IS NULL, g.fd " + dir + ", g.repo"
	case "actnow":
		if !s.digestStoreOK(ctx) {
			return nil, 0, false, nil
		}
		digestActHits.Add(1)
		extra = `, m AS (SELECT sd.repo, SUM(a.n) v FROM sd JOIN digest_act a ON a.digest=sd.dg JOIN image_scans i ON i.digest=a.digest AND i.ok=1 GROUP BY sd.repo)`
		order = "COALESCE(m.v,0) " + dir + ", g.repo"
	case "scanned":
		extra = `, m AS (SELECT sd.repo, MAX(COALESCE(CAST(strftime('%s', i.scanned_at) AS INTEGER),0)) v FROM sd JOIN image_scans i ON i.digest=sd.dg GROUP BY sd.repo)`
		order = "COALESCE(m.v,0) " + dir + ", g.repo"
	case "findings": // the worst severity of its scanned digests, then the number of findings
		// image_summary has one row of severity counts for each digest (digest_counts has many)
		extra = `, m AS (SELECT sd.repo, MIN(CASE WHEN i.crit>0 THEN 0 WHEN i.high>0 THEN 1 WHEN i.med>0 THEN 2 WHEN i.low>0 THEN 3 WHEN i.unk>0 THEN 4 END) w,
 SUM(i.crit+i.high+i.med+i.low+i.unk) n FROM sd JOIN image_summary i ON i.digest=sd.dg GROUP BY sd.repo)`
		order = "((5-COALESCE(m.w,5))*1000000000+MIN(COALESCE(m.n,0),999999999)) " + dir + ", g.repo"
	default:
		order = "g.repo " + dir
	}
	join := ""
	if extra != "" {
		join = " LEFT JOIN m ON m.repo=g.repo"
	}
	with := `WITH cc AS MATERIALIZED (SELECT c.image_repo AS repo, c.host AS host, c.image_digest AS dg, ` + ctrRankSQL + ` AS rk
 FROM containers c ` + ctrScanJoin + `
 WHERE c.host IN (SELECT value FROM json_each(?1)) AND ` + hostScopeSQL("c.host", "?2") + `
  AND (?3='' OR instr(lower(c.name),?3)>0 OR instr(lower(c.image_ref),?3)>0 OR instr(lower(c.compose_project),?3)>0)),
 g AS (SELECT repo, COUNT(*) AS n, COUNT(DISTINCT host) AS hc, COUNT(DISTINCT NULLIF(dg,'')) AS dc, MIN(NULLIF(dg,'')) AS fd, MAX(rk) AS sc FROM cc GROUP BY repo)`
	if extra != "" {
		// the digests whose results apply: scanned or limited, with a digest
		with += `, sd AS (SELECT DISTINCT repo, dg FROM cc WHERE rk<=1 AND dg<>'')` + extra
	}
	type pr struct {
		repo  string
		total int
	}
	rows, err := queryAll(ctx, s.db, with+` SELECT g.repo, COUNT(*) OVER () FROM g`+join+` ORDER BY `+order+` LIMIT ?4 OFFSET ?5`, // #nosec G202 -- order comes from a fixed list
		func(r *sql.Rows, v *pr) error { return r.Scan(&v.repo, &v.total) },
		jsonNames(okHosts), sc.json(), q, limit, max(f.Offset, 0))
	if err != nil {
		return nil, 0, false, err
	}
	for _, r := range rows {
		repos = append(repos, r.repo)
		total = r.total
	}
	if len(rows) == 0 { // a page past the end carries no count
		if err := s.db.QueryRowContext(ctx, with+` SELECT COUNT(*) FROM g`, jsonNames(okHosts), sc.json(), q).Scan(&total); err != nil {
			return nil, 0, false, err
		}
	}
	return repos, total, true, nil
}
