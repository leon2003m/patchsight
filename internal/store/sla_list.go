package store

import (
	"context"
	"database/sql"
	"strconv"
	"strings"
)

// The paged, sorted list of the overdue findings (/overdue). Host findings and image findings are
// two lists (OverdueHosts and OverdueImages); both use the exception CTE and the index parts of the
// summary queries (sla.go, sla_image.go), so the list holds exactly the findings the counts hold.

// Sources of the overdue list.
const (
	OverdueHosts  = "hosts"
	OverdueImages = "images"
)

// OverdueFilter selects, orders and pages the overdue list. Tier is the SLA tier (0 act-now, 1 high,
// 2 rest), -1 = all. Sort is one of "tier", "due", "cve", "where", "pkg", "fixed" ("" = tier); rows with an
// equal key keep the order tier, most overdue first.
type OverdueFilter struct {
	Source string
	// Total is the number of overdue findings the filter selects (the count of the page's tab and tier). With it
	// a page sorted by CVE, host or package can read the lives in the order of an index and stop after the
	// page, when most findings are overdue. 0 = unknown: the overdue findings are sorted.
	Total int
	walk  bool // set by OverdueListScoped
	// forceWalk makes the walk path the one used (tests).
	forceWalk bool
	// Host narrows the list to one host (the host findings of it, or the images that run on it).
	Host string
	// Digest narrows the image list to one image digest ("" = all).
	Digest        string
	Tier          int
	Sort          string
	Desc          bool
	Offset, Limit int
}

// OverdueRow is one row of the overdue list. Where is the host name, or the image repository for an image
// finding; Digest is set for an image finding; Title for a host finding.
type OverdueRow struct {
	VulnID, Where, Pkg, Installed, Fixed string
	Tier, Days                           int
	Title, Digest                        string
}

// slaKeyExpr is the sort column of a sort key that the index parts do not hold (name is the host name or
// the image repository column).
func slaKeyExpr(sort, name string) string {
	switch sort {
	case "cve":
		return "l.vuln_id"
	case "where":
		return name
	case "pkg":
		return "l.pkg"
	}
	return "l.fixed_version"
}

// slaNarrowOrder is the order of the sort keys that the index parts already hold: the tier and the
// time over the limit (in seconds, so the order is the same before and after the join). id names the id column.
func slaNarrowOrder(sort string, desc bool, id string) string {
	dir := map[bool]string{false: " ASC", true: " DESC"}[desc]
	if sort == "due" {
		return "over" + dir + ", cls ASC, " + id + " ASC"
	}
	return "cls" + dir + ", over DESC, " + id + " ASC"
}

// slaNarrow reports whether the page can be cut before the join: the sort key is in the index parts.
func slaNarrow(sort string) bool { return sort == "" || sort == "tier" || sort == "due" }

// slaListSQL lists the overdue lives of src: the exceptions that are overdue (and not paused) and the
// overdue lives of the index that are no exception. @pwlimit and @pwoff are named values, like the host of a one-host scope.
func slaListSQL(src slaSrc, f OverdueFilter, rowSel, rowJoin, extra string) string {
	cond := func(col string) string {
		if f.Tier < 0 {
			return ""
		}
		return ` AND ` + col + `=` + strconv.Itoa(f.Tier)
	}
	parts := []string{`SELECT id, ecls AS cls, eover AS over FROM e WHERE eover>0 AND NOT paused` + cond("ecls")}
	for rank := 0; rank < slaRanks; rank++ {
		cls := min(rank, 2)
		if f.Tier >= 0 && cls != f.Tier {
			continue
		}
		c := strconv.Itoa(cls)
		parts = append(parts, `SELECT l.id, `+c+`, ?3-l.sla_at-?`+strconv.Itoa(4+cls)+` FROM `+src.tbl+` l INDEXED BY `+src.idx+
			` WHERE `+src.pred+` AND l.tier_rank=`+strconv.Itoa(rank)+` AND l.sla_at<=?3-?`+strconv.Itoa(4+cls)+
			` AND `+src.in+` AND l.id NOT IN (SELECT id FROM e)`)
	}
	all := strings.Join(parts, ` UNION ALL `)
	if slaNarrow(f.Sort) {
		// the page is cut from the narrow rows (id, tier, time over); only its rows are joined
		return `WITH ` + slaParams + src.exc + `
 SELECT vuln, wh, pkg, inst, fixed, cls, days, ` + extra + ` FROM (
  SELECT t.cls AS cls, t.over AS over, t.over/86400 AS days, l.id AS lid, ` + rowSel + `
  FROM (SELECT id, cls, over FROM (` + all + `) ORDER BY ` + slaNarrowOrder(f.Sort, f.Desc, "id") + ` LIMIT @pwlimit OFFSET @pwoff) t
  JOIN ` + src.tbl + ` l ON l.id=t.id ` + rowJoin + `)
 ORDER BY ` + slaNarrowOrder(f.Sort, f.Desc, "lid")
	}
	if f.walk {
		return slaWalkSQL(src, f, rowSel, extra)
	}
	// the rows are sorted by key, tier and time over with only these columns joined, then the page is cut and
	// joined again for the columns it shows
	dir := map[bool]string{false: " ASC", true: " DESC"}[f.Desc]
	order := "k" + dir + ", cls ASC, over DESC, "
	keyJoin := ""
	if f.Sort == "where" {
		keyJoin = rowJoin
	}
	return `WITH ` + slaParams + src.exc + `
 SELECT vuln, wh, pkg, inst, fixed, cls, days, ` + extra + ` FROM (
  SELECT p.cls AS cls, p.over AS over, p.over/86400 AS days, p.k AS k, l.id AS lid, ` + rowSel + `
  FROM (SELECT t.id AS id, t.cls AS cls, t.over AS over, ` + slaKeyExpr(f.Sort, src.name) + ` AS k
   FROM (` + all + `) t JOIN ` + src.tbl + ` l ON l.id=t.id ` + keyJoin + `
   ORDER BY ` + order + `id ASC LIMIT @pwlimit OFFSET @pwoff) p
  JOIN ` + src.tbl + ` l ON l.id=p.id ` + rowJoin + `)
 ORDER BY ` + order + `lid ASC`
}

// slaWalkSQL lists a page sorted by a text key: it reads the lives in the order of the key from an index and stops
// after the page. A life is in the list when it is overdue by the index rule and is no exception, or when it is an
// exception (the CTE e) that is overdue and not paused. Rows with an equal key keep the order of the index.
func slaWalkSQL(src slaSrc, f OverdueFilter, rowSel, extra string) string {
	dir := map[bool]string{false: " ASC", true: " DESC"}[f.Desc]
	from, order, where := src.walk(f.Sort, dir)
	cls := `MIN(l.tier_rank,2)`
	tier := ""
	if f.Tier >= 0 {
		tier = ` AND COALESCE(e.ecls,` + cls + `)=` + strconv.Itoa(f.Tier)
	}
	return `WITH ` + slaParams + src.exc + `
 SELECT vuln, wh, pkg, inst, fixed, cls, days, ` + extra + ` FROM (
  SELECT COALESCE(e.ecls,` + cls + `) AS cls, CASE WHEN e.id IS NULL THEN ?3-l.sla_at-(` + slaLim(cls) + `) ELSE e.eover END/86400 AS days,
   l.id AS lid, ` + slaKeyExpr(f.Sort, src.name) + ` AS k, ` + rowSel + `
  FROM ` + from + ` LEFT JOIN e ON e.id=l.id
  WHERE ` + src.pred + ` AND ` + where + tier + `
   AND (CASE WHEN e.id IS NULL THEN l.sla_at<=?3-(` + slaLim(cls) + `) ELSE e.eover>0 AND NOT e.paused END)
  ORDER BY ` + order + ` LIMIT @pwlimit OFFSET @pwoff)
 ORDER BY k` + dir + `, lid` + dir
}

// OverdueListScoped lists the overdue findings of one source for the scope, one page. Use OverdueScoped
// or OverdueImagesScoped for the total.
func (s *Store) OverdueListScoped(ctx context.Context, sc Scope, days [SLATiers]int, f OverdueFilter) ([]OverdueRow, error) {
	var q string
	if f.Host != "" {
		sc = sc.only(f.Host)
	}
	f.walk = f.forceWalk
	if !f.walk && !slaNarrow(f.Sort) && sc.All && f.Host == "" && f.Digest == "" && f.Total >= slaWalkMin {
		f.walk = s.slaWalkPays(ctx, f)
	}
	if f.Source == OverdueImages {
		q = slaListSQL(slaImageSrc(sc, f.Digest), f, `l.vuln_id AS vuln, g.repo AS wh, l.pkg AS pkg, l.installed AS inst, l.fixed_version AS fixed, g.digest AS dg`,
			`JOIN hist_digests g ON g.id=l.digest_id`, `'', dg`)
	} else {
		q = slaListSQL(slaHostSrc(sc), f, `l.vuln_id AS vuln, h.name AS wh, l.pkg AS pkg, l.installed AS inst, l.fixed_version AS fixed`,
			`JOIN hist_hosts h ON h.id=l.host_id`, `COALESCE((SELECT g.title FROM finding_groups g WHERE g.host=wh AND g.vuln_id=vuln LIMIT 1),''), ''`)
	}
	limit := f.Limit
	if limit < 1 {
		limit = 100
	}
	extra := []any{sql.Named("pwlimit", limit), sql.Named("pwoff", max(f.Offset, 0))}
	if f.Source == OverdueImages && f.Digest != "" {
		extra = append(extra, sql.Named("pwdigest", f.Digest))
	}
	return queryAll(ctx, s.q(), q, scanOverdueRow, s.slaArgs(sc, days, extra...)...) // #nosec G202 -- constant fragments, every value is bound
}

func scanOverdueRow(r *sql.Rows, v *OverdueRow) error {
	cols := []any{&v.VulnID, &v.Where, &v.Pkg, &v.Installed, &v.Fixed, &v.Tier, &v.Days, &v.Title, &v.Digest}
	return r.Scan(cols...)
}

// slaWalkMin is the fewest overdue findings for which a page can pay to walk an index: below it, sorting them is quick.
const slaWalkMin = 1000

// slaWalkMaxRows is how many index rows a page may read when it walks an index in the order of its sort key.
const slaWalkMaxRows = 150000

// slaWalkPays reports whether the page sorted by an index reads fewer than slaWalkMaxRows rows. The walk reads the
// rows in key order and skips those that are not overdue, so it reads about (offset + limit) * lives / overdue rows.
// With only a few overdue findings it would read nearly the whole index: the overdue ones are sorted instead.
func (s *Store) slaWalkPays(ctx context.Context, f OverdueFilter) bool {
	idx, tbl, pred := "fl_k_pkg", "finding_life", slaPred
	if f.Source == OverdueImages {
		idx, tbl, pred = "il_k_pkg", "image_life", slaImagePred
	}
	var n int
	if f.Source == OverdueImages && f.Sort == "where" {
		// the walk by repository tests the digest first (sla_image.go), so it reads only the lives of the digests that
		// run: the fixable findings that digest_counts holds for them
		if err := s.q().QueryRowContext(ctx, `SELECT COALESCE(SUM(c.n),0) FROM digest_counts c JOIN hist_digests g ON g.digest=c.digest
 WHERE c.hasfix=1 AND g.id IN (SELECT cd.digest_id FROM container_deploy cd WHERE cd.to_at IS NULL AND cd.proven=1)`).Scan(&n); err != nil {
			return false
		}
	} else if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tbl+` INDEXED BY `+idx+` WHERE `+strings.ReplaceAll(pred, "l.", "")).Scan(&n); err != nil { // #nosec G202 -- constant fragments
		return false
	}
	limit := f.Limit
	if limit < 1 {
		limit = 100
	}
	return int64(f.Offset+limit)*int64(n) <= int64(slaWalkMaxRows)*int64(f.Total)
}
