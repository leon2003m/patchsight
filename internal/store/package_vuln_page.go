package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"sync/atomic"
)

// pvFastHits counts the pages that packageInventoryVulnFast answered (the tests check that the stored path ran).
var pvFastHits atomic.Int64

// pvSortMatches is the number of search matches up to which the packages without an open CVE are read and sorted.
const pvSortMatches = 3000

// packageInventoryVulnFast answers the sorts by vulnerability for the every-host scope without a search text
// from package_stats and package_vuln: the packages with an open CVE come from package_vuln in the sort order,
// the others from package_stats by host count, and only the rows of the page are read. ok=false: use the
// other path (the host sets of package_stats differ). The order is the one of sortPackagesByVuln. A search
// text (without a comma) is tested with instr on the name and the source names.
func (s *Store) packageInventoryVulnFast(ctx context.Context, inv *PackageInventory, sc Scope, src pkgSrc, dh, lh string, f PackageFilter, q string, limit, offset int) (ok bool, err error) {
	ok, err = s.pkgSrcKinds(ctx, inv, src, dh, lh)
	if err != nil || !ok {
		return false, err
	}
	pvFastHits.Add(1)
	if !inv.KindKnown(f.Kind) {
		return true, nil
	}
	where := ` WHERE 1`
	var fargs []any
	if src.scoped {
		where += ` AND s.scope=?`
		fargs = append(fargs, src.tenant)
	}
	if f.Kind != "" {
		where += ` AND s.kind=?`
		fargs = append(fargs, f.Kind)
	}
	if q != "" {
		// Every row is tested with instr: the full-text index inside the join with package_vuln took minutes
		// at 1.5M findings. The test is the one of the grouped scan (name, or a source name).
		where += ` AND (s.name LIKE ? ESCAPE '\' OR instr(s.srcs, ?)>0)`
		fargs = append(fargs, likeContains(q), q)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+src.table()+` s`+where, fargs...).Scan(&inv.Total); err != nil { // #nosec G202 -- constant fragments, values bound
		return false, err
	}
	var withVuln int
	countVuln := func() error {
		if q != "" && inv.Total <= pvSortMatches {
			// few matches: the matches drive and probe package_vuln (the walk over the rows of package_vuln costs more)
			return s.db.QueryRowContext(ctx, `SELECT COUNT(v.kind) FROM `+src.table()+` s LEFT JOIN package_vuln v ON v.scope=? AND v.kind=s.kind AND v.name=s.name`+where,
				append([]any{src.tenant}, fargs...)...).Scan(&withVuln) // #nosec G202 -- constant fragments, values bound
		}
		return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM package_vuln v CROSS JOIN `+src.table()+` s ON s.kind=v.kind AND s.name=v.name`+where+` AND v.scope=?`, append(slices.Clone(fargs), src.tenant)...).Scan(&withVuln) // #nosec G202 -- constant fragments, values bound
	}
	key, desc := f.Sort, f.Desc
	var order string
	switch {
	case key == "cves" && desc:
		order = `v.n DESC, v.worst, s.hosts DESC, s.name, s.kind`
	case key == "cves":
		order = `v.n, v.worst, s.hosts DESC, s.name, s.kind`
	case key == "worst" && desc:
		order = `v.worst DESC, v.n DESC, s.hosts DESC, s.name, s.kind`
	default:
		order = `v.worst, v.n DESC, s.hosts DESC, s.name, s.kind`
	}
	hostsDescIdx := `package_stats_hosts_desc`
	if src.scoped {
		hostsDescIdx = `package_scope_stats_hosts_desc`
	}
	// vulnSeg reads the packages with an open CVE. A search with many matches also gets the number of these rows
	// from the same read (a window count): a second pass over the matches would test every row with instr again.
	// seenVuln is set when the read gave that number.
	seenVuln := false
	vulnSeg := func(off, n int) ([]PackageRow, error) {
		wc := q != "" && inv.Total > pvSortMatches
		cnt := ``
		if wc {
			cnt = `, COUNT(*) OVER ()`
		}
		return queryAll(ctx, s.db, `SELECT s.kind, s.name, s.versions, s.hosts, v.n, v.worst`+cnt+` FROM package_vuln v CROSS JOIN `+src.table()+` s ON s.kind=v.kind AND s.name=v.name`+where+
			` AND v.scope=? ORDER BY `+order+` LIMIT ? OFFSET ?`, // #nosec G202 -- constant fragments, values bound
			func(r *sql.Rows, p *PackageRow) error {
				if wc {
					seenVuln = true
					return r.Scan(&p.Kind, &p.Name, &p.Versions, &p.Hosts, &p.OpenCVEs, &p.Worst, &withVuln)
				}
				return r.Scan(&p.Kind, &p.Name, &p.Versions, &p.Hosts, &p.OpenCVEs, &p.Worst)
			}, append(slices.Clone(fargs), src.tenant, n, off)...)
	}
	quietSeg := func(off, n int) ([]PackageRow, error) {
		// walk the index of the order (no sort); a search with few matches reads the matches and sorts them instead:
		// the walk would test every row of the tenant (srcs is not in the index)
		from, ord := ` INDEXED BY `+hostsDescIdx, `s.hosts DESC`
		if q != "" && inv.Total <= pvSortMatches {
			from, ord = ``, `s.hosts+0 DESC`
		}
		return queryAll(ctx, s.db, `SELECT s.kind, s.name, s.versions, s.hosts FROM `+src.table()+` s`+from+where+
			` AND NOT EXISTS (SELECT 1 FROM package_vuln v WHERE v.scope=? AND v.kind=s.kind AND v.name=s.name) ORDER BY `+ord+`, s.name, s.kind LIMIT ? OFFSET ?`, // #nosec G202 -- constant fragments, values bound
			func(r *sql.Rows, p *PackageRow) error {
				p.Worst = PackageNoVuln
				return r.Scan(&p.Kind, &p.Name, &p.Versions, &p.Hosts)
			}, append(slices.Clone(fargs), src.tenant, n, off)...)
	}
	quietFirst := (key == "worst" && desc) || (key == "cves" && !desc)
	first, second := vulnSeg, quietSeg
	if quietFirst {
		first, second = quietSeg, vulnSeg
		if err := countVuln(); err != nil {
			return false, err
		}
	} else if offset < inv.Total {
		// the packages with an open CVE come first: read their page now; the count comes with it when it can
		pre, err := vulnSeg(offset, limit)
		if err != nil {
			return false, err
		}
		if !seenVuln { // not read with the page (no search, few matches, or the page is past the rows)
			if err := countVuln(); err != nil {
				return false, err
			}
		}
		first = func(int, int) ([]PackageRow, error) { return pre, nil }
	}
	c1 := withVuln
	if quietFirst {
		c1 = inv.Total - withVuln
	}
	if offset < inv.Total {
		if offset < c1 {
			rows, err := first(offset, min(limit, c1-offset))
			if err != nil {
				return false, err
			}
			inv.Rows = rows
		}
		if need := limit - len(inv.Rows); need > 0 && offset+len(inv.Rows) >= c1 {
			rows, err := second(max(offset-c1, 0), need)
			if err != nil {
				return false, err
			}
			inv.Rows = append(inv.Rows, rows...)
		}
	}
	if err := s.attachHostKernelCVEs(ctx, sc, inv.Rows); err != nil {
		return false, err
	}
	if q != "" && len(inv.Rows) > 0 {
		return true, s.packageDetailsFast(ctx, inv, dh, lh)
	}
	return true, nil
}

// likeContains is the LIKE pattern "contains q" with the wildcards of q escaped (escape character backslash). LIKE
// ignores the case of ASCII letters only, like lower() does, and it does not make a copy of the name for each row.
func likeContains(q string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(q) + "%"
}
