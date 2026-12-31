package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"sort"
	"strings"
)

// Bounds of the fleet-wide package inventory (the /packages page).
const (
	// PackageKindOS is the kind of operating-system packages of every format; the other kinds are
	// the ecosystems of lang_packages (pypi, npm, composer ...).
	PackageKindOS = EcoOS
	// MaxPackageQueryRunes bounds the search text.
	MaxPackageQueryRunes = 100
	// MaxPackagePage is the default number of packages of one page;
	// MaxPackagePageSize bounds a requested Limit.
	MaxPackagePage     = 25
	MaxPackagePageSize = 500
	// MaxPackageVersions and MaxPackageHostNames bound what is listed per package
	// and per version; the counts stay exact.
	MaxPackageVersions  = 50
	MaxPackageHostNames = 50
	// packageDetailRows is a hard cap on the (package, version, host) rows read.
	packageDetailRows = 50000
)

// PackageFilter selects the packages of PackageInventoryScoped.
type PackageFilter struct {
	// Query is a case-insensitive substring of the package name (dpkg: also the
	// source package name). Empty = every package. It is cut at MaxPackageQueryRunes.
	// Case folding is ASCII only (SQLite lower()).
	Query string
	// Kind is "" (all), PackageKindOS or a language ecosystem. An unknown
	// kind matches nothing.
	Kind string
	// Sort is one of PackageSortKeys ("name", "kind", "versions", "hosts",
	// "cves", "worst"); an unknown or empty value means the default order: worst
	// open severity first, then most open CVEs, most hosts, name, kind. Desc
	// reverses the primary column. Ties are broken by name, kind.
	Sort string
	Desc bool
	// Limit is the page size (1..MaxPackagePageSize, default MaxPackagePage), Offset the first row.
	Limit, Offset int
}

// PackageSortKeys are the accepted PackageFilter.Sort values.
var PackageSortKeys = []string{"name", "kind", "versions", "hosts", "cves", "worst"}

// packageOrderSQL maps a whitelisted sort key to an ORDER BY clause. User input
// is never interpolated: only the constant strings below are returned.
func packageOrderSQL(key string, desc bool) string {
	dir := "ASC"
	if desc {
		dir = "DESC"
	}
	switch key {
	case "name":
		return `name ` + dir + `, kind ` + dir
	case "kind":
		return `kind ` + dir + `, name`
	case "versions":
		return `COUNT(DISTINCT version) ` + dir + `, name, kind`
	case "hosts":
		return `COUNT(DISTINCT host) ` + dir + `, name, kind`
	}
	return `COUNT(DISTINCT host) DESC, name, kind`
}

// PackageRow is one package (kind + name) in the overview.
type PackageRow struct {
	Kind, Name      string
	Versions, Hosts int // distinct versions, distinct hosts
	// OpenCVEs is the number of distinct open CVEs of the package on the hosts in
	// scope (assessed-not-affected and the kernel findings of system containers
	// are not counted); Worst is the severity rank of the worst one (0 CRITICAL
	// .. 4 UNKNOWN, PackageNoVuln = none).
	OpenCVEs, Worst int
	// HostKernelCVEs is the number of distinct CVEs of the kernel package in system containers (lxc and
	// the like) in scope. They are not in OpenCVEs: the running kernel belongs to the host of the container.
	// Only the rows of a page have it.
	HostKernelCVEs int
}

// PackageNoVuln is PackageRow.Worst of a package without an open CVE.
const PackageNoVuln = 5

// PackageVersion is one version of a package with the hosts that run it.
type PackageVersion struct {
	Version   string
	Hosts     int      // number of hosts
	HostNames []string // at most MaxPackageHostNames, sorted
}

// PackageGroup is the per-version breakdown of one PackageRow.
type PackageGroup struct {
	Kind, Name   string
	Versions     []PackageVersion // newest first, at most MaxPackageVersions
	MoreVersions int              // versions not listed
}

// PackageInventory is the answer of PackageInventoryScoped.
type PackageInventory struct {
	Kinds  []string // kinds present in the scope (dpkg first, then ecosystems); for the filter
	Total  int      // packages matching the filter (all pages)
	Rows   []PackageRow
	Groups []PackageGroup // set when Query is not empty: one per row, same order
	// Hosts is the number of hosts in the scope. NoDpkgHosts have no current dpkg
	// list (stale, cut off or missing) and NoLangHosts no known language-package
	// list: their packages are NOT in the result, which never means "not
	// installed". LangTruncatedHosts are included, but cut their list at the cap.
	Hosts, NoDpkgHosts, NoLangHosts, LangTruncatedHosts int
}

// KindKnown reports whether kind is a filter value of the inventory.
func (p PackageInventory) KindKnown(kind string) bool {
	return kind == "" || slices.Contains(p.Kinds, kind)
}

// packageUnionSQL is the (kind, name, version, host, source) rows of the hosts
// with a usable list (?1 = dpkg hosts, ?2 = lang hosts, JSON arrays of names),
// restricted again to the scope (?3).
const packageUnionSQL = `SELECT '` + PackageKindOS + `' AS kind, name, version, host, source_name AS src FROM packages WHERE ` +
	`host IN (SELECT value FROM json_each(?1)) AND ` + `(?3='` + allJSON + `' OR host IN (SELECT name FROM hosts WHERE tenant_id IN (SELECT value FROM json_each(?3))))` + `
 UNION ALL
 SELECT ecosystem, name, version, host, '' FROM lang_packages WHERE ` +
	`host IN (SELECT value FROM json_each(?2)) AND ` + `(?3='` + allJSON + `' OR host IN (SELECT name FROM hosts WHERE tenant_id IN (SELECT value FROM json_each(?3))))`

// packageMatchSQL filters the union by kind (?4) and lowercase query (?5).
const packageMatchSQL = `(?4='' OR kind=?4) AND (?5='' OR instr(lower(name), ?5)>0 OR instr(lower(src), ?5)>0)`

func jsonNames(names []string) string {
	if names == nil {
		names = []string{}
	}
	b, _ := json.Marshal(names) // []string always marshals
	return string(b)
}

// normPackageFilter returns the lowercase, cut search text and the page bounds.
func normPackageFilter(f PackageFilter) (q string, limit, offset int) {
	q = strings.ToLower(strings.TrimSpace(f.Query))
	if r := []rune(q); len(r) > MaxPackageQueryRunes {
		q = string(r[:MaxPackageQueryRunes])
	}
	limit = f.Limit
	if limit < 1 || limit > MaxPackagePageSize {
		limit = MaxPackagePage
	}
	return q, limit, max(f.Offset, 0)
}

// pkgQuerier is the read side shared by *sql.DB and *sql.Tx.
type pkgQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// pkgHostRow is the package-list state of one host.
type pkgHostRow struct {
	name, tenant         string
	dpkgOK, langOK       bool
	langUnknown, langCut bool
}

// listPackageHosts reads the hosts that match cond (a SQL condition on h, args bound) with the state of
// their package lists, sorted by name. The rule of "usable list" lives here only.
func (s *Store) listPackageHosts(ctx context.Context, q pkgQuerier, cond string, args ...any) ([]pkgHostRow, error) {
	rows, err := q.QueryContext(ctx, `
SELECT h.name, COALESCE(h.tenant_id,''), h.truncated_items, h.stale_items, h.packages_at, h.updated_at, `+itemClocksSQL+`, h.lang_state, h.lang_truncated
FROM hosts h WHERE `+cond+` ORDER BY h.name`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() // every return path; the early Close frees the single pool connection
	var out []pkgHostRow
	for rows.Next() {
		var h pkgHostRow
		var trunc, stale, pkgsAt, upd, clocks, langState string
		var langTrunc int
		if err := rows.Scan(&h.name, &h.tenant, &trunc, &stale, &pkgsAt, &upd, &clocks, &langState, &langTrunc); err != nil {
			_ = rows.Close()
			return nil, err
		}
		st := ageStale(splitItems(stale), pkgsAt, upd, clocks, s.now())
		h.dpkgOK = !(slices.Contains(splitItems(trunc), keyPackages) || slices.Contains(st, keyPackages))
		h.langUnknown = langState != StateOK
		h.langOK = !h.langUnknown
		h.langCut = h.langOK && langTrunc == 1
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close() // the pool may have one connection: release it before more queries
	return out, nil
}

// packageHosts splits the hosts of sc into the ones whose dpkg list and lang list
// count (sorted by name) and fills the host counters of inv.
func (s *Store) packageHosts(ctx context.Context, q pkgQuerier, sc Scope, inv *PackageInventory) (dpkgHosts, langHosts []string, err error) {
	hs, err := s.listPackageHosts(ctx, q, hostScopeSQL("h.name", "?1"), sc.json())
	if err != nil {
		return nil, nil, err
	}
	for _, h := range hs {
		inv.Hosts++
		if h.dpkgOK {
			dpkgHosts = append(dpkgHosts, h.name)
		} else {
			inv.NoDpkgHosts++
		}
		if h.langUnknown {
			inv.NoLangHosts++
		} else {
			langHosts = append(langHosts, h.name)
			if h.langCut {
				inv.LangTruncatedHosts++
			}
		}
	}
	return dpkgHosts, langHosts, nil
}

// packageVulnProbeMax is the number of names up to which packageVulnMap probes the findings by host and name.
const packageVulnProbeMax = 300

// packageVulnNamesMax is the number of packages up to which the vulnerability map is read for their names only.
const packageVulnNamesMax = 3000

// usePackageStatsForVulnSort lets the sorts by vulnerability take their packages from package_stats
// (the tests switch it off to compare with the grouped scan).
var usePackageStatsForVulnSort = true

// PackageInventoryScoped lists the packages of the hosts in sc: dpkg packages
// and language packages together, grouped by kind and name. Only hosts whose
// list is current are read (dpkg: the package item is neither cut off nor
// stale; lang: the list is known); the others are counted, never silently
// treated as "not installed".
func (s *Store) PackageInventoryScoped(ctx context.Context, sc Scope, f PackageFilter) (PackageInventory, error) {
	var inv PackageInventory
	dpkgHosts, langHosts, err := s.packageHosts(ctx, s.db, sc, &inv)
	if err != nil {
		return inv, err
	}

	scj := sc.json()
	dh, lh := jsonNames(dpkgHosts), jsonNames(langHosts)
	q, limit, offset := normPackageFilter(f)

	// The sort by vulnerabilities needs the numbers of every package: it takes the
	// grouped scan. The other sorts get the numbers of the page rows afterwards.
	vulnSort := f.Sort == "" || f.Sort == "cves" || f.Sort == "worst" || !slices.Contains(PackageSortKeys, f.Sort)
	// Fleet-wide viewers whose host sets match the precomputed statistics take the
	// indexed path; tenant-restricted scopes (and stale sets) use the grouped scan below.
	// A viewer of one tenant reads the rows of that tenant (package_scope_stats, docs/SCALE.md section 33).
	src, stored := pkgSrc{}, sc.All
	if key, ok := s.storedScopeKey(ctx, sc); ok && !sc.All {
		src, stored = pkgSrc{scoped: true, tenant: key}, true
	}
	if stored && !vulnSort && (!src.scoped || !strings.Contains(q, ",")) {
		if ok, err := s.packageInventoryFast(ctx, &inv, src, dh, lh, f, q, limit, offset); err != nil || ok {
			if err == nil {
				err = s.attachPackageVulns(ctx, sc, inv.Rows, nil)
			}
			return inv, err
		}
	}

	// The sorts by vulnerability of a fleet-wide viewer read only the rows of the page, from package_stats and
	// the stored counts (package_vuln_page.go).
	if stored && vulnSort && !strings.Contains(q, ",") && s.packageVulnFresh(ctx) {
		if ok, err := s.packageInventoryVulnFast(ctx, &inv, sc, src, dh, lh, f, q, limit, offset); err != nil || ok {
			return inv, err
		}
	}

	// A fleet-wide viewer whose host sets match the statistics lists the candidates from them: the
	// grouped scan below reads every package row to count the versions and hosts of each package.
	var all []PackageRow
	fastRows := false
	if sc.All && vulnSort && usePackageStatsForVulnSort && !strings.Contains(q, ",") {
		rows, ok, ferr := s.packageStatsRows(ctx, &inv, dh, lh, f, q)
		if ferr != nil {
			return inv, ferr
		}
		if ok {
			all, fastRows = rows, true
			if !inv.KindKnown(f.Kind) {
				return inv, nil
			}
		}
	}
	if !fastRows {
		// Kinds present among the hosts that count.
		ecos, err := queryAll(ctx, s.db, `SELECT DISTINCT ecosystem FROM lang_packages WHERE `+
			`host IN (SELECT value FROM json_each(?1)) AND `+hostScopeSQL("host", "?2")+` ORDER BY ecosystem`,
			func(r *sql.Rows, e *string) error { return r.Scan(e) }, lh, scj)
		if err != nil {
			return inv, err
		}
		var haveDpkg bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM packages WHERE host IN (SELECT value FROM json_each(?1)) AND `+
			hostScopeSQL("host", "?2")+`)`, dh, scj).Scan(&haveDpkg); err != nil {
			return inv, err
		}
		if haveDpkg {
			inv.Kinds = append(inv.Kinds, PackageKindOS)
		}
		for _, e := range ecos {
			if e != PackageKindOS {
				inv.Kinds = append(inv.Kinds, e)
			}
		}
		if !inv.KindKnown(f.Kind) {
			return inv, nil
		}

		// One grouped pass over the packages gives the total and the page: the groups
		// are few (distinct names), the rows many.
		order := packageOrderSQL(f.Sort, f.Desc)
		if vulnSort {
			order = `name, kind`
		}
		all, err = queryAll(ctx, s.db, `SELECT kind, name, COUNT(DISTINCT version), COUNT(DISTINCT host) FROM (`+packageUnionSQL+`) WHERE `+packageMatchSQL+
			` GROUP BY kind, name ORDER BY `+order,
			func(r *sql.Rows, p *PackageRow) error { return r.Scan(&p.Kind, &p.Name, &p.Versions, &p.Hosts) },
			dh, lh, scj, f.Kind, q)
		if err != nil {
			return inv, err
		}
	}
	if vulnSort {
		// a small result needs the vulnerabilities of its names only (an index read), a large one all of them
		var names []string
		if len(all) <= packageVulnNamesMax {
			names = make([]string, 0, len(all))
			for _, r := range all {
				names = append(names, r.Name)
			}
		}
		vm, verr := s.packageVulnMap(ctx, sc, names)
		if verr != nil {
			return inv, verr
		}
		for i := range all {
			setPackageVuln(&all[i], vm)
		}
		sortPackagesByVuln(all, f.Sort, f.Desc)
	}
	inv.Total = len(all)
	if offset < len(all) {
		inv.Rows = all[offset:min(offset+limit, len(all))]
	}
	if err == nil && !vulnSort {
		err = s.attachPackageVulns(ctx, sc, inv.Rows, nil)
	}
	if err == nil && vulnSort {
		err = s.attachHostKernelCVEs(ctx, sc, inv.Rows)
	}
	if err != nil || q == "" || len(inv.Rows) == 0 {
		return inv, err
	}

	if fastRows {
		return inv, s.packageDetailsFast(ctx, &inv, dh, lh)
	}
	// Per-version breakdown of the page's packages.
	keys := make([]string, len(inv.Rows))
	for i, r := range inv.Rows {
		keys[i] = r.Kind + "\x1f" + r.Name
	}
	det, err := queryAll(ctx, s.db, `SELECT DISTINCT kind, name, version, host FROM (`+packageUnionSQL+`)
 WHERE kind||char(31)||name IN (SELECT value FROM json_each(?4)) ORDER BY kind, name, version, host LIMIT ?5`,
		func(r *sql.Rows, v *pkgDetail) error { return r.Scan(&v.kind, &v.name, &v.version, &v.host) },
		dh, lh, scj, jsonNames(keys), packageDetailRows)
	if err != nil {
		return inv, err
	}
	buildPackageGroups(&inv, det)
	return inv, nil
}

// pkgDetail is one (package, version, host) row of the version breakdown.
type pkgDetail struct{ kind, name, version, host string }

// buildPackageGroups fills inv.Groups (one per row of inv.Rows) from det, which
// must be sorted by kind, name, version, host.
func buildPackageGroups(inv *PackageInventory, det []pkgDetail) {
	byKey := map[string]map[string][]string{} // key -> version -> hosts
	for _, d := range det {
		k := d.kind + "\x1f" + d.name
		if byKey[k] == nil {
			byKey[k] = map[string][]string{}
		}
		byKey[k][d.version] = append(byKey[k][d.version], d.host)
	}
	for _, r := range inv.Rows {
		g := PackageGroup{Kind: r.Kind, Name: r.Name}
		vs := byKey[r.Kind+"\x1f"+r.Name]
		versions := make([]string, 0, len(vs))
		for v := range vs {
			versions = append(versions, v)
		}
		sort.Slice(versions, func(i, j int) bool {
			if c := CompareDebVersions(versions[i], versions[j]); c != 0 {
				return c > 0
			}
			return versions[i] > versions[j]
		})
		for i, v := range versions {
			if i >= MaxPackageVersions {
				g.MoreVersions = len(versions) - i
				break
			}
			hs := vs[v] // sorted by the query
			pv := PackageVersion{Version: v, Hosts: len(hs), HostNames: hs}
			if len(hs) > MaxPackageHostNames {
				pv.HostNames = hs[:MaxPackageHostNames]
			}
			g.Versions = append(g.Versions, pv)
		}
		inv.Groups = append(inv.Groups, g)
	}
}

type pkgVuln struct{ n, worst int }

func setPackageVuln(r *PackageRow, vm map[string]pkgVuln) {
	r.Worst = PackageNoVuln
	if v, ok := vm[r.Kind+"\x1f"+r.Name]; ok {
		r.OpenCVEs, r.Worst = v.n, v.worst
	}
}

// attachPackageVulns fills OpenCVEs and Worst of the rows (one query for the names of the rows).
func (s *Store) attachPackageVulns(ctx context.Context, sc Scope, rows []PackageRow, _ []string) error {
	if len(rows) == 0 {
		return nil
	}
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		names = append(names, r.Name)
	}
	vm, err := s.packageVulnMap(ctx, sc, names)
	if err != nil {
		return err
	}
	for i := range rows {
		setPackageVuln(&rows[i], vm)
	}
	return s.attachHostKernelCVEs(ctx, sc, rows)
}

// attachHostKernelCVEs fills HostKernelCVEs of the rows (the CVEs of the kernel packages in system containers).
func (s *Store) attachHostKernelCVEs(ctx context.Context, sc Scope, rows []PackageRow) error {
	if len(rows) == 0 {
		return nil
	}
	// the count is of the findings on system-container hosts: with none in scope, there is nothing to read
	var sysHosts int
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM hosts h WHERE `+hostScopeSQL("h.name", "?1")+` AND h.virt_container IN `+systemContainerSQL+`)`, sc.json()).Scan(&sysHosts); err != nil {
		return err
	}
	if sysHosts == 0 {
		return nil
	}
	names := make([]string, 0, len(rows))
	for _, r := range rows {
		names = append(names, r.Name)
	}
	hk, err := queryAll(ctx, s.db, `SELECT pkg, COUNT(DISTINCT vuln_id) FROM findings
WHERE ecosystem='os' AND pkg IN (SELECT value FROM json_each(?3)) AND `+hostScopeSQL("findings.host", "?2")+`
 AND NOT `+activeNotAffected1+`
 AND COALESCE((SELECT virt_container FROM hosts WHERE name=findings.host),'') IN `+systemContainerSQL+` AND `+noEffectPkgSQLConst+`
GROUP BY pkg`,
		func(r *sql.Rows, x *pkgCount) error { return r.Scan(&x.name, &x.n) },
		s.nowStr(), sc.json(), jsonNames(names))
	if err != nil {
		return err
	}
	byName := map[string]int{}
	for _, x := range hk {
		byName[x.name] = x.n
	}
	for i := range rows {
		if rows[i].Kind == PackageKindOS {
			rows[i].HostKernelCVEs = byName[rows[i].Name]
		}
	}
	return nil
}

// packageVulnMap counts the open CVEs and the worst severity per (kind, name) of
// the hosts in sc. names limits it to these package names (nil = every package).
// The OS packages are the os ecosystem; the kernel findings of a system container and the
// findings assessed not affected are left out, like in every other count.
func (s *Store) packageVulnMap(ctx context.Context, sc Scope, names []string) (map[string]pkgVuln, error) {
	if key, ok := s.storedScopeKey(ctx, sc); ok && s.packageVulnFresh(ctx) {
		return s.storedPackageVulns(ctx, key, names) // package_vuln.go: no count from the findings
	}
	if names != nil && len(names) <= packageVulnProbeMax {
		return s.packageVulnMapQuery(ctx, sc, names, s.nowStr())
	}
	// every package, or too many names to probe: the whole map, which is kept while nothing changed.
	// The caller looks its names up in it, so a map with more packages than asked for does no harm.
	return s.packageVulnMapAll(ctx, sc)
}

// packageVulnMapQuery is packageVulnMap read from the findings at the time now.
func (s *Store) packageVulnMapQuery(ctx context.Context, sc Scope, names []string, now string) (map[string]pkgVuln, error) {
	type row struct {
		kind, name string
		n, worst   int
	}
	nj := "null"
	if names != nil {
		nj = jsonNames(names)
	}
	// The system-container hosts are a small set: read once and probed, not looked up for every
	// finding row. The assessment test stays a correlated lookup: a probe of the (host, CVE) pair
	// in a materialized set costs 4 us per row with a few hundred assessments. (A covering index on
	// the findings made this read 3 times faster and every scan write 30% slower: not kept.)
	// A few names: the hosts drive and the index (host, ecosystem, package) answers each probe. The
	// planner cannot use that index for a package list without the host, and reads every finding.
	from := `findings`
	args := []any{now, sc.json(), EcoGitHubRepo, nj}
	if names != nil {
		ecos, err := queryAll(ctx, s.q(), `SELECT DISTINCT ecosystem FROM findings WHERE ecosystem<>?1`, func(r *sql.Rows, e *string) error { return r.Scan(e) }, EcoGitHubRepo)
		if err != nil {
			return nil, err
		}
		from = `(SELECT f.* FROM hosts hh CROSS JOIN findings f ON f.host=hh.name AND f.ecosystem IN (SELECT value FROM json_each(?5)) AND f.pkg IN (SELECT value FROM json_each(?4))) AS findings`
		args = append(args, jsonNames(ecos))
	}
	rows, err := queryAll(ctx, s.q(), `WITH scn AS MATERIALIZED (SELECT name FROM hosts WHERE virt_container IN `+systemContainerSQL+`)
SELECT CASE WHEN ecosystem IN ('os','nvd-cpe') THEN '`+PackageKindOS+`' ELSE ecosystem END, pkg, COUNT(DISTINCT vuln_id),
 MIN(CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END)
FROM `+from+` WHERE ecosystem<>?3 AND (?4='null' OR pkg IN (SELECT value FROM json_each(?4))) AND `+hostScopeSQL("findings.host", "?2")+`
 AND NOT `+activeNotAffected1+`
 AND NOT (host IN (SELECT name FROM scn) AND `+noEffectPkgSQLConst+`)
GROUP BY 1, 2`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.kind, &x.name, &x.n, &x.worst) }, args...)
	if err != nil {
		return nil, err
	}
	out := make(map[string]pkgVuln, len(rows))
	for _, r := range rows {
		out[r.kind+"\x1f"+r.name] = pkgVuln{r.n, r.worst}
	}
	return out, nil
}

// sortPackagesByVuln orders the rows by the vulnerability keys. The default:
// worst severity first, then most open CVEs, most hosts. "worst": the same, and
// desc puts the packages without a CVE first. "cves": desc is most open CVEs
// first (like every numeric column). Ties: hosts (most first), name, kind.
func sortPackagesByVuln(rows []PackageRow, key string, desc bool) {
	slices.SortStableFunc(rows, func(a, b PackageRow) int {
		switch key {
		case "cves":
			if a.OpenCVEs != b.OpenCVEs {
				c := b.OpenCVEs - a.OpenCVEs
				if !desc {
					c = -c
				}
				return c
			}
			if a.Worst != b.Worst {
				return a.Worst - b.Worst
			}
		default:
			if a.Worst != b.Worst {
				c := a.Worst - b.Worst
				if key == "worst" && desc {
					c = -c
				}
				return c
			}
			if a.OpenCVEs != b.OpenCVEs {
				return b.OpenCVEs - a.OpenCVEs
			}
		}
		if a.Hosts != b.Hosts {
			return b.Hosts - a.Hosts
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Kind, b.Kind)
	})
}

// usePackageVulnMemo lets packageVulnMapAll keep its map (the tests switch it off).
var usePackageVulnMemo = true

// vulnMapMemo is the vulnerability map of one scope at one data version, valid from at until the first
// assessment that is in force at at expires.
type vulnMapMemo struct {
	dv        int64
	at, until string
	m         map[string]pkgVuln
}

// packageVulnMapAll is packageVulnMap for every package. The read costs 0.7 s at 1.5M findings. The map
// is kept for the scope while no commit changed the database (PRAGMA data_version, see rowcols.go) and
// no assessment in force has expired: the pages of the package overview and its searches share it.
func (s *Store) packageVulnMapAll(ctx context.Context, sc Scope) (map[string]pkgVuln, error) {
	now := s.nowStr()
	h := s.rowColsHolder()
	key := sc.json()
	_, dv, ok := h.state(ctx, s.path)
	ok = ok && usePackageVulnMemo && s.txq == nil
	if ok {
		h.mu.Lock()
		m := h.vm[key]
		h.mu.Unlock()
		if m != nil && m.dv == dv && now >= m.at && now < m.until {
			return m.m, nil
		}
	}
	vm, err := s.packageVulnMapQuery(ctx, sc, nil, now)
	if err != nil || !ok {
		return vm, err
	}
	var until sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MIN(expires_at) FROM assessments WHERE state='not_affected' AND expires_at>?1`, now).Scan(&until); err != nil {
		// Best effort on purpose: vm was computed correctly; only keeping it in the cache failed.
		softErr("pkg-vuln-map-cache", "package vulnerability map not cached: cannot read the assessment expiry", err)
		return vm, nil
	}
	if _, dv2, ok2 := h.state(ctx, s.path); !ok2 || dv2 != dv {
		return vm, nil // a commit came in while reading: the map may be of either state
	}
	u := "\xff" // no assessment in force: valid until the next commit
	if until.Valid {
		u = until.String
	}
	h.mu.Lock()
	if h.vm == nil {
		h.vm = map[string]*vulnMapMemo{}
	}
	if len(h.vm) >= 4 {
		clear(h.vm)
	}
	h.vm[key] = &vulnMapMemo{dv: dv, at: now, until: u, m: vm}
	h.mu.Unlock()
	return vm, nil
}
