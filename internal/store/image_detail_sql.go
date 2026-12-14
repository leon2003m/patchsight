package store

import (
	"context"
	"database/sql"
	"slices"
)

// useImageDetailSQL lets the tests switch the SQL paging of the image page off, to compare it with the old path
// (imageDetailFindingsSlow, which reads every finding of the digest and sorts in Go).
var useImageDetailSQL = true

// imageAssessedVulns lists the CVE ids that count as assessed for the image page: a current not_affected
// assessment exists for every (host, repository) pair of the containers (allAssessed, for all CVEs at once).
func imageAssessedVulns(pairs map[[2]string]bool, cur map[[3]string]*Assessment) []string {
	if len(pairs) == 0 {
		return nil
	}
	for p := range pairs {
		if p[1] == "" {
			return nil
		}
	}
	n := map[string]int{}
	for k, a := range cur {
		if a.Active && pairs[[2]string{k[0], k[1]}] {
			n[k[2]]++
		}
	}
	var out []string
	for v, c := range n {
		if c == len(pairs) {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return out
}

// imageDetailOrder is the ORDER BY of the image page. Every key ends in the primary key of image_findings (CVE,
// package, installed version), so the order is total and a page never repeats or skips a row.
func imageDetailOrder(key string, desc bool) string {
	dir := map[bool]string{false: " ASC", true: " DESC"}[desc]
	var o string
	switch key {
	case "cve":
		o = `f.vuln_id` + dir
	case "pkg":
		o = `f.pkg` + dir
	case "fixed":
		o = `CASE WHEN f.fixed_version<>'' THEN '0'||f.fixed_version ELSE '1' END` + dir
	case "act":
		o = `act` + dir // 0 = act now: first when ascending
	default:
		o = `f.sevrank` + dir + `, act` + dir
	}
	return o + `, f.vuln_id, f.pkg, f.installed`
}

// imageDetailFindingsSQL fills the finding parts of the image page from SQL: the counts by one grouped read,
// the language findings in order, and only the rows of the page (ORDER BY with LIMIT and OFFSET).
func (s *Store) imageDetailFindingsSQL(ctx context.Context, d *ImageDetail, digest string, pairs map[[2]string]bool, cur map[[3]string]*Assessment, sort string, desc bool, offset, limit int) error {
	assessed := jsonNames(imageAssessedVulns(pairs, cur))
	actExpr := `(CASE WHEN ` + imageActSQL(s.thirdEPSSFloor()) + ` THEN 0 ELSE 1 END)`
	const isAssessed = `(f.vuln_id IN (SELECT value FROM json_each(?2)))`
	type grp struct {
		assessed, lang, rank, act, n int
	}
	gs, err := queryAll(ctx, s.db, `SELECT `+isAssessed+`, f.ecosystem<>'deb', f.sevrank, `+actExpr+`, COUNT(*) FROM image_findings f WHERE f.digest=?1 GROUP BY 1,2,3,4`, // #nosec G202 -- constant fragments, the floor is a formatted number
		func(r *sql.Rows, g *grp) error { return r.Scan(&g.assessed, &g.lang, &g.rank, &g.act, &g.n) }, digest, assessed)
	if err != nil {
		return err
	}
	for _, g := range gs {
		if g.assessed == 1 {
			d.Assessed += g.n
			continue
		}
		sev := sevNames[min(max(g.rank, 0), 4)]
		d.Total += g.n
		d.Severities.Add(sev, g.n)
		if g.act == 0 {
			d.ActNow += g.n
		}
		if g.lang == 1 {
			d.LangTotal += g.n
			d.LangSeverities.Add(sev, g.n)
		}
	}
	if d.LangTotal > 0 {
		d.LangFindings, err = queryAllPtrs(ctx, s.db, `SELECT f.ecosystem, f.pkg, f.installed, f.vuln_id, f.severity, f.fixed_version, f.title, f.path FROM image_findings f
 WHERE f.digest=?1 AND f.ecosystem<>'deb' AND NOT `+isAssessed+` ORDER BY f.sevrank, f.ecosystem, f.pkg, f.vuln_id, f.path, f.installed`,
			func(v *ImageLangFinding) []any {
				return []any{&v.Ecosystem, &v.Pkg, &v.Installed, &v.VulnID, &v.Severity, &v.Fixed, &v.Title, &v.Path}
			}, digest, assessed)
		if err != nil {
			return err
		}
	}
	if d.Total == 0 || offset >= d.Total {
		return nil
	}
	type pageRow struct {
		ImageDetailFinding
		act int
	}
	rows, err := queryAllPtrs(ctx, s.db, `SELECT f.vuln_id, f.severity, f.pkg, f.installed, f.fixed_version, f.title, f.ecosystem, f.path, `+actExpr+` AS act FROM image_findings f
 WHERE f.digest=?1 AND NOT `+isAssessed+` ORDER BY `+imageDetailOrder(sort, desc)+` LIMIT ?3 OFFSET ?4`, // #nosec G202 -- constant fragments, the floor is a formatted number
		func(v *pageRow) []any {
			return []any{&v.VulnID, &v.Severity, &v.Pkg, &v.Installed, &v.Fixed, &v.Title, &v.Ecosystem, &v.Path, &v.act}
		}, digest, assessed, limit, max(offset, 0))
	for _, r := range rows {
		r.ActNow = r.act == 0
		d.Findings = append(d.Findings, r.ImageDetailFinding)
	}
	return err
}
