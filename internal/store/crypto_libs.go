package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"patchsight/internal/cryptolibs"
)

// The cryptography library inventory: which hosts and container images run which
// cryptographic library in which version. It reads the package lists that the
// collector already stores (packages, lang_packages) and the package names of
// the image findings; nothing is written and no table of its own exists.

// Bounds of the cryptography library inventory.
const (
	MaxCryptoPage     = 50
	MaxCryptoPageSize = 500
)

// Sort keys of CryptoLibrariesScoped.
const (
	CryptoSortFamily  = "family"
	CryptoSortName    = "name"
	CryptoSortKind    = "kind"
	CryptoSortVersion = "version"
	CryptoSortHosts   = "hosts"
	CryptoSortImages  = "images"
)

// CryptoSortKeys are the accepted CryptoLibFilter.Sort values.
var CryptoSortKeys = []string{CryptoSortFamily, CryptoSortName, CryptoSortKind, CryptoSortVersion, CryptoSortHosts, CryptoSortImages}

// CryptoLibKey names one library version: Kind is an ecosystem key of package
// cryptolibs ("os" for dpkg packages and the OS packages of images).
type CryptoLibKey struct{ Kind, Name, Version string }

// CryptoLibRow is one library version with the number of hosts and images that run it.
type CryptoLibRow struct {
	Family string
	CryptoLibKey
	Hosts, Images int
}

// CryptoLibFilter selects, orders and pages CryptoLibrariesScoped.
type CryptoLibFilter struct {
	Query cryptolibs.Query
	// Sort is a CryptoSort* key (default: family, then name, then newest version first).
	Sort          string
	Desc          bool
	Limit, Offset int
}

// CryptoLibPage is the answer of CryptoLibrariesScoped.
type CryptoLibPage struct {
	Rows  []CryptoLibRow // one page
	Total int            // library versions that match (all pages)
	// Families and Names count the distinct library families and package names among the matches.
	Families, Names int
	// Hosts is the number of hosts in scope; NoDpkgHosts and NoLangHosts have no current package list
	// (see PackageInventory): their libraries are not in the result, which never means "not installed".
	Hosts, NoDpkgHosts, NoLangHosts, LangTruncatedHosts int
	// Images is the number of image digests that containers in scope run.
	Images int
}

// cryptoRanges is the JSON array of [lo, hi) name ranges that the queries read.
func cryptoRanges(rs []cryptolibs.Range) string {
	a := make([][2]string, len(rs))
	for i, r := range rs {
		a[i] = [2]string{r.Lo, r.Hi}
	}
	b, _ := json.Marshal(a) // never fails
	return string(b)
}

const cryptoRangeCTE = `r(lo,hi) AS (SELECT json_extract(value,'$[0]'), json_extract(value,'$[1]') FROM json_each(?1))`

type cryptoHit struct {
	eco, name, version string
	n                  int
	osID               string // OS packages only: the os_id of the hosts of this hit
}

// cryptoImageDigests is the CTE of the image digests that containers in scope run (?3 = scope).
const cryptoImageDigests = `d(dg) AS (SELECT DISTINCT image_digest FROM containers WHERE image_digest<>'' AND ref_ok=1 AND ` + `(?3='` + allJSON + `' OR host IN (SELECT name FROM hosts WHERE tenant_id IN (SELECT value FROM json_each(?3)))))`

// CryptoLibrariesScoped lists the cryptography library versions on the hosts and images in sc that match the
// query, sorted over all matches and then paged. Hosts without a current list are counted, not read.
func (s *Store) CryptoLibrariesScoped(ctx context.Context, sc Scope, set *cryptolibs.Set, f CryptoLibFilter) (CryptoLibPage, error) {
	var pg CryptoLibPage
	var inv PackageInventory
	dpkgHosts, langHosts, err := s.packageHosts(ctx, s.db, sc, &inv)
	if err != nil {
		return pg, err
	}
	pg.Hosts, pg.NoDpkgHosts, pg.NoLangHosts, pg.LangTruncatedHosts = inv.Hosts, inv.NoDpkgHosts, inv.NoLangHosts, inv.LangTruncatedHosts
	scj := sc.json()
	type key struct{ kind, name, version string }
	agg := map[key]*CryptoLibRow{}
	osIDs := map[key]map[string]bool{} // OS rows: the os_id of the hosts that have this version
	add := func(h cryptoHit, fam string, host bool) {
		k := key{h.eco, strings.ToLower(h.name), h.version}
		r := agg[k]
		if r == nil {
			r = &CryptoLibRow{Family: fam, CryptoLibKey: CryptoLibKey{Kind: h.eco, Name: h.name, Version: h.version}}
			agg[k] = r
		}
		if h.eco == cryptolibs.EcoOS {
			if osIDs[k] == nil {
				osIDs[k] = map[string]bool{}
			}
			osIDs[k][h.osID] = true
		}
		if host {
			r.Hosts += h.n
		} else {
			r.Images += h.n
		}
	}

	hosts, err := queryAll(ctx, s.db, `WITH `+cryptoRangeCTE+` SELECT 'os', p.name, p.version, COUNT(DISTINCT p.host), COALESCE(h.os_id,'') FROM r CROSS JOIN packages p INDEXED BY packages_by_name ON p.name>=r.lo AND p.name<r.hi
 LEFT JOIN hosts h ON h.name=p.host
 WHERE p.host IN (SELECT value FROM json_each(?2)) GROUP BY p.name, p.version, h.os_id`, scanCryptoOSHit, cryptoRanges(set.Ranges(cryptolibs.EcoOS)), jsonNames(dpkgHosts))
	if err != nil {
		return pg, err
	}
	lang, err := queryAll(ctx, s.db, `WITH `+cryptoRangeCTE+` SELECT CASE p.ecosystem WHEN 'maven' THEN 'java' ELSE p.ecosystem END, p.name, p.version, COUNT(DISTINCT p.host) FROM r CROSS JOIN lang_packages p INDEXED BY lang_packages_by_name ON p.name>=r.lo AND p.name<r.hi
 WHERE p.host IN (SELECT value FROM json_each(?2)) AND NOT `+unparsedRow+` GROUP BY p.ecosystem, p.name, p.version`, scanCryptoHit,
		cryptoRanges(set.Ranges(cryptolibs.EcoPyPI, cryptolibs.EcoNPM, cryptolibs.EcoComposer, cryptolibs.EcoCargo, cryptolibs.EcoGo, cryptolibs.EcoJava)), jsonNames(langHosts))
	if err != nil {
		return pg, err
	}
	for _, h := range append(hosts, lang...) {
		if fam := set.Match(h.eco, h.name); fam != "" {
			add(h, fam, true)
		}
	}
	imgs, err := queryAll(ctx, s.db, `WITH `+cryptoRangeCTE+`, `+cryptoImageDigests+` SELECT '', f.pkg, f.installed, COUNT(DISTINCT f.digest) FROM r CROSS JOIN image_findings f INDEXED BY image_findings_pkgver ON f.pkg>=r.lo AND f.pkg<r.hi
 WHERE f.digest IN (SELECT dg FROM d) GROUP BY f.pkg, f.installed`, scanCryptoHit, cryptoRanges(set.Ranges()), "", scj)
	if err != nil {
		return pg, err
	}
	for _, h := range imgs {
		if fam, eco := set.MatchImage(h.name); fam != "" {
			h.eco = eco
			add(h, fam, false)
		}
	}
	if err := s.db.QueryRowContext(ctx, `WITH `+cryptoImageDigests+` SELECT COUNT(*) FROM d`, nil, nil, scj).Scan(&pg.Images); err != nil {
		return pg, err
	}

	q := f.Query
	rows := make([]CryptoLibRow, 0, len(agg))
	fams, names := map[string]bool{}, map[string]bool{}
	for k, r := range agg {
		if !cryptoQueryMatches(q, *r, osIDs[k]) {
			continue
		}
		rows = append(rows, *r)
		fams[r.Family] = true
		names[r.Kind+"\x00"+strings.ToLower(r.Name)] = true
	}
	pg.Total, pg.Families, pg.Names = len(rows), len(fams), len(names)
	// The sort and the cut are done by SQLite over the rows that match (one row for each library version, not
	// for each host), with the dpkg order (collation debver) for the versions.
	limit := f.Limit
	if limit < 1 || limit > MaxCryptoPageSize {
		limit = MaxCryptoPage
	}
	if useCryptoLibsSQL {
		page, err := s.cryptoRowsPage(ctx, rows, f.Sort, f.Desc, limit, max(f.Offset, 0))
		if err != nil {
			return pg, err
		}
		pg.Rows = page
		return pg, nil
	}
	sortCryptoRows(rows, f.Sort, f.Desc)
	off := max(f.Offset, 0)
	if off < len(rows) {
		pg.Rows = rows[off:min(len(rows), off+limit)]
	}
	return pg, nil
}

// useCryptoLibsSQL turns the paging of the library list in SQL on; false is the old sort in Go (the test oracle).
var useCryptoLibsSQL = true

// cryptoRowsPage returns one sorted page of rows. The order is the one of sortCryptoRows.
func (s *Store) cryptoRowsPage(ctx context.Context, rows []CryptoLibRow, key string, desc bool, limit, off int) ([]CryptoLibRow, error) {
	if len(rows) == 0 || off >= len(rows) {
		return nil, nil
	}
	if !slices.Contains(CryptoSortKeys, key) {
		key, desc = CryptoSortFamily, false
	}
	type jr struct {
		F string `json:"f"`
		K string `json:"k"`
		N string `json:"n"`
		V string `json:"v"`
		H int    `json:"h"`
		I int    `json:"i"`
	}
	js := make([]jr, len(rows))
	for i, r := range rows {
		js[i] = jr{r.Family, r.Kind, r.Name, r.Version, r.Hosts, r.Images}
	}
	b, _ := json.Marshal(js) // never fails
	dir := ""
	if desc {
		dir = " DESC"
	}
	prim := map[string]string{CryptoSortFamily: "lower(f)", CryptoSortName: "lower(n)", CryptoSortKind: "k", CryptoSortVersion: "v COLLATE debver",
		CryptoSortHosts: "h", CryptoSortImages: "i"}[key] + dir
	return queryAll(ctx, s.db, `SELECT f, k, n, v, h, i FROM (SELECT json_extract(value,'$.f') f, json_extract(value,'$.k') k, json_extract(value,'$.n') n,
 json_extract(value,'$.v') v, json_extract(value,'$.h') h, json_extract(value,'$.i') i FROM json_each(?1))
 ORDER BY `+prim+`, lower(f), lower(n), k, v COLLATE debver DESC, v LIMIT ?2 OFFSET ?3`,
		func(r *sql.Rows, x *CryptoLibRow) error {
			return r.Scan(&x.Family, &x.Kind, &x.Name, &x.Version, &x.Hosts, &x.Images)
		}, string(b), limit, off)
}

func scanCryptoHit(r *sql.Rows, h *cryptoHit) error {
	return r.Scan(&h.eco, &h.name, &h.version, &h.n)
}

func scanCryptoOSHit(r *sql.Rows, h *cryptoHit) error {
	return r.Scan(&h.eco, &h.name, &h.version, &h.n, &h.osID)
}

// cryptoQueryMatches applies the name part and the version test of q. An OS row compares by the
// rules of every OS family that has this version (osIDs, the os_id of its hosts): it matches when
// any of them says so, a false alarm is better than a missed library.
func cryptoQueryMatches(q cryptolibs.Query, r CryptoLibRow, osIDs map[string]bool) bool {
	if q.Text != "" && !strings.Contains(strings.ToLower(r.Family), q.Text) && !strings.Contains(strings.ToLower(r.Name), q.Text) {
		return false
	}
	if r.Kind != cryptolibs.EcoOS || len(osIDs) == 0 {
		return CryptoVersionMatches(r.Kind, r.Version, q.Op, q.Ver)
	}
	for id := range osIDs {
		if CryptoVersionMatchesOrder(r.Kind, r.Version, q.Op, q.Ver, VersionOrderForOS(id)) {
			return true
		}
	}
	return false
}

// noEpoch drops the epoch ("1:") of a Debian-style version.
func noEpoch(v string) string {
	if e, rest, ok := strings.Cut(v, ":"); ok && e != "" && strings.Trim(e, "0123456789") == "" {
		return rest
	}
	return v
}

// CryptoVersionMatches tests the installed version of a library of the given kind against "op want"
// (op is "", "<", "<=", ">", ">=" or "="; "" matches everything). The comparison is the Debian one. An
// epoch is ignored unless want has one. For OS packages, a want without a "-" is compared with the
// upstream part of the installed version only, so "< 3.0.13" matches 3.0.11-1~deb12u2 and
// "= 3.0.11" matches every build of 3.0.11. An unknown version always matches: it cannot be ruled out.
func CryptoVersionMatches(kind, have, op, want string) bool {
	return CryptoVersionMatchesOrder(kind, have, op, want, CompareDebVersions)
}

// CryptoVersionMatchesOrder is CryptoVersionMatches with the version order of the host family
// (a nil cmp is dpkg's); the order applies to OS packages only, other kinds keep dpkg's.
func CryptoVersionMatchesOrder(kind, have, op, want string, cmp VersionOrder) bool {
	if cmp == nil || kind != cryptolibs.EcoOS {
		cmp = CompareDebVersions
	}
	if op == "" || want == "" {
		return true
	}
	if have == "" || have == "unknown" {
		return true
	}
	if !strings.Contains(want, ":") {
		have = noEpoch(have)
	}
	if kind == cryptolibs.EcoOS && !strings.Contains(want, "-") {
		_, have, _ = splitDebVersion(have)
	}
	c := cmp(have, want)
	switch op {
	case "<":
		return c < 0
	case "<=":
		return c <= 0
	case ">":
		return c > 0
	case ">=":
		return c >= 0
	}
	return c == 0
}

func sortCryptoRows(rows []CryptoLibRow, key string, desc bool) {
	if !slices.Contains(CryptoSortKeys, key) {
		key, desc = CryptoSortFamily, false
	}
	cmpStr := func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) }
	slices.SortStableFunc(rows, func(a, b CryptoLibRow) int {
		c := 0
		switch key {
		case CryptoSortFamily:
			c = cmpStr(a.Family, b.Family)
		case CryptoSortName:
			c = cmpStr(a.Name, b.Name)
		case CryptoSortKind:
			c = strings.Compare(a.Kind, b.Kind)
		case CryptoSortVersion:
			c = CompareDebVersions(a.Version, b.Version)
		case CryptoSortHosts:
			c = a.Hosts - b.Hosts
		case CryptoSortImages:
			c = a.Images - b.Images
		}
		if desc {
			c = -c
		}
		if c != 0 {
			return c
		}
		// ties: family, name, kind, newest version first
		if c = cmpStr(a.Family, b.Family); c != 0 {
			return c
		}
		if c = cmpStr(a.Name, b.Name); c != 0 {
			return c
		}
		if c = strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return CompareDebVersions(b.Version, a.Version)
	})
}

// Sort keys of CryptoLibraryUsersScoped.
const (
	CryptoUserSortType  = "type"
	CryptoUserSortName  = "name"
	CryptoUserSortHosts = "hosts"
)

// CryptoUserTypes are the values of CryptoUser.Type.
const (
	CryptoUserHost  = "host"
	CryptoUserImage = "image"
)

// CryptoUser is one host or one image that runs a library version. For an image, Name is one of its
// references, Digest its digest and Hosts the number of hosts in scope that run it (a host counts 1).
type CryptoUser struct {
	Type, Name, Digest string
	Hosts              int
}

// CryptoUsersFilter orders and pages CryptoLibraryUsersScoped.
type CryptoUsersFilter struct {
	Sort          string
	Desc          bool
	Limit, Offset int
}

// CryptoUsersPage is the answer of CryptoLibraryUsersScoped.
type CryptoUsersPage struct {
	Family        string // "" = the name is no cryptography library of the list
	Rows          []CryptoUser
	Total         int
	HostN, ImageN int
	// Hosts, NoDpkgHosts and NoLangHosts: see CryptoLibPage.
	Hosts, NoDpkgHosts, NoLangHosts int
}

// CryptoLibraryUsersScoped lists the hosts and images in sc that run one library version, sorted over
// all of them and then paged. Only a name of the cryptography library list is answered (Family is "" otherwise
// and the page is empty), so the page cannot be used as a general package lookup.
func (s *Store) CryptoLibraryUsersScoped(ctx context.Context, sc Scope, set *cryptolibs.Set, lib CryptoLibKey, f CryptoUsersFilter) (CryptoUsersPage, error) {
	var pg CryptoUsersPage
	var inv PackageInventory
	dpkgHosts, langHosts, err := s.packageHosts(ctx, s.db, sc, &inv)
	if err != nil {
		return pg, err
	}
	pg.Hosts, pg.NoDpkgHosts, pg.NoLangHosts = inv.Hosts, inv.NoDpkgHosts, inv.NoLangHosts
	if pg.Family = set.Match(lib.Kind, lib.Name); pg.Family == "" {
		if fam, eco := set.MatchImage(lib.Name); eco == lib.Kind {
			pg.Family = fam
		}
	}
	if pg.Family == "" {
		return pg, nil
	}
	// One UNION of the host rows and the image rows. The order, the count and the cut are done by SQLite, so
	// a library on 100,000 hosts is never loaded as a whole. ?1 name, ?2 version, ?3 scope, ?4 ecosystem, ?5 hosts.
	var parts []string
	var hostSQL string
	switch lib.Kind {
	case cryptolibs.EcoOS:
		hostSQL = `SELECT DISTINCT host FROM packages WHERE name=?1 AND version=?2 AND host IN (SELECT value FROM json_each(?5))`
	case cryptolibs.EcoPyPI, cryptolibs.EcoNPM, cryptolibs.EcoComposer, cryptolibs.EcoCargo, cryptolibs.EcoGo, cryptolibs.EcoJava:
		hostSQL = `SELECT DISTINCT host FROM lang_packages WHERE ecosystem=?4 AND name=?1 AND version=?2 AND NOT ` + unparsedRow + ` AND host IN (SELECT value FROM json_each(?5))`
	}
	eco := lib.Kind
	var hostsJSON string
	switch lib.Kind {
	case cryptolibs.EcoOS:
		hostsJSON = jsonNames(dpkgHosts)
	case cryptolibs.EcoJava:
		eco, hostsJSON = EcoMaven, jsonNames(langHosts) // the host inventory calls the Java ecosystem "maven"
	default:
		hostsJSON = jsonNames(langHosts)
	}
	if hostSQL != "" {
		parts = append(parts, `SELECT 'host' AS type, host AS name, '' AS digest, 1 AS hosts FROM (`+hostSQL+`)`)
	}
	imageSQL := ""
	if fam, ieco := set.MatchImage(lib.Name); fam != "" && ieco == lib.Kind {
		imageSQL = `SELECT 'image' AS type, MIN(c.image_ref) AS name, c.image_digest AS digest, COUNT(DISTINCT c.host) AS hosts FROM containers c
 WHERE c.ref_ok=1 AND c.image_digest IN (SELECT dg FROM d) AND c.image_digest IN (SELECT digest FROM image_findings WHERE pkg=?1 AND installed=?2)
 AND ` + hostScopeSQL("c.host", "?3") + ` GROUP BY c.image_digest`
		parts = append(parts, imageSQL)
	}
	if len(parts) == 0 {
		return pg, nil
	}
	// The CTE of the image digests uses ?3 only; the unused ?4 and ?5 are bound in every statement.
	with := `WITH ` + cryptoImageDigests + ` `
	args := []any{lib.Name, lib.Version, sc.json(), eco, hostsJSON}
	if hostSQL != "" {
		if err := s.db.QueryRowContext(ctx, with+`SELECT COUNT(*) FROM (`+hostSQL+`)`, args...).Scan(&pg.HostN); err != nil {
			return pg, err
		}
	}
	if imageSQL != "" {
		if err := s.db.QueryRowContext(ctx, with+`SELECT COUNT(*) FROM (`+imageSQL+`)`, args...).Scan(&pg.ImageN); err != nil {
			return pg, err
		}
	}
	pg.Total = pg.HostN + pg.ImageN
	key, desc := f.Sort, f.Desc
	if key != CryptoUserSortType && key != CryptoUserSortName && key != CryptoUserSortHosts {
		key, desc = CryptoUserSortType, false
	}
	dir := ""
	if desc {
		dir = " DESC"
	}
	order := map[string]string{CryptoUserSortType: "type" + dir, CryptoUserSortName: "lower(name)" + dir, CryptoUserSortHosts: "hosts" + dir}[key]
	limit := f.Limit
	if limit < 1 || limit > MaxCryptoPageSize {
		limit = MaxCryptoPage
	}
	rows, err := queryAll(ctx, s.db, with+`SELECT type, name, digest, hosts FROM (`+strings.Join(parts, " UNION ALL ")+`) ORDER BY `+order+`, type, lower(name), digest LIMIT ?6 OFFSET ?7`,
		func(r *sql.Rows, u *CryptoUser) error { return r.Scan(&u.Type, &u.Name, &u.Digest, &u.Hosts) },
		append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return pg, err
	}
	pg.Rows = rows
	return pg, nil
}
