package store

import (
	"context"
	"database/sql"

	"patchsight/internal/inventory"
	"strings"
)

// Package sources: the origins the collector reports for the packages that no configured
// Debian/Ubuntu archive carries (out_of_distro). An origin is the apt Release "o=" value of a
// third-party repository, or OriginNoArchive for packages that only dpkg's status file knows.
// Newer agents also report the Release label and the repository (host, path, suite; never user info).
// The distro archives themselves are not recorded per package, and neither are dnf/yum repositories:
// nothing here is invented, so a package that is not listed
// under any source comes from a distro archive, or from a host that did not report origins.

// OriginNoArchive is the origin of packages that no configured archive carries.
const OriginNoArchive = "dpkg-status"

// NoArchiveTitle is the name shown for OriginNoArchive.
const NoArchiveTitle = "Local .deb / no archive"

// genericOrigins are the default origin names of repository tools and mirrors: they say which tool built the
// repository, not which repository it is.
var genericOrigins = map[string]bool{"freight": true, "debs": true, "aptly": true, "reprepro": true, "artifactory": true, "nexus": true, "unlabeled": true}

// placeholderName reports whether an origin or label does not identify a repository: empty, "unlabeled",
// a name that starts with "." (aptly and reprepro write ". noble") or a tool default.
func placeholderName(s string) bool {
	return s == "" || strings.HasPrefix(s, ".") || genericOrigins[strings.ToLower(s)]
}

// SourceName is the name under which packages are grouped on /sources: the origin when it is a real name,
// else the Release label, else the repository ("host/path suite") the agent reported, else the origin as
// it is (agents that report no repository). OriginNoArchive stays as it is.
func SourceName(origin, label, repo string) string {
	switch {
	case origin == OriginNoArchive || !placeholderName(origin):
		return origin
	case !placeholderName(label):
		return label
	case repo != "":
		return repo
	}
	return origin
}

// SourceTitle is the text shown for a source name.
func SourceTitle(source string) string {
	if source == OriginNoArchive {
		return NoArchiveTitle
	}
	return source
}

// MaxSourceQueryRunes bounds the search text of the source list.
const MaxSourceQueryRunes = 100

// SourceFilter selects and orders the list of package sources: Query is a case-insensitive substring of the
// origin; Sort is "name" (default), "hosts" or "packages".
type SourceFilter = ListFilter

// SourceRow is one package source with its fleet counts.
type SourceRow struct {
	Source    string // the grouping name (SourceName), the key of the detail page
	Title     string // Source as shown
	Origin    string // the raw apt origin, shown as secondary text when it differs from Source
	Label     string // Release label, for the known-source match
	RawOrigin string // the raw origin even when it equals Source, for the known-source match
	Repo      string // "host/path suite" of the repository, when the agent reported it
	Hosts     int
	Packages  int // distinct package names
	Versions  int // distinct (name, version) rows over all hosts
}

// SourceList is the answer of SourcesScoped.
type SourceList struct {
	Total int // sources matching (all pages)
	Rows  []SourceRow
	// Hosts is the number of hosts in scope; NoOrigin of them did not report origins (item missing, rejected
	// or no known distro): their sources are unknown, which is not the same as "no third-party source".
	Hosts, NoOrigin int
}

func sourceOrder(sort string, desc bool) string {
	col := map[string]string{"hosts": "hosts", "packages": "packages"}[sort]
	dir := map[bool]string{false: "ASC", true: "DESC"}[desc]
	if col == "" {
		return "lower(source) " + dir + ", source " + dir
	}
	return col + " " + dir + ", lower(source) ASC, source ASC"
}

func sourceQuery(q string) string {
	q = strings.ToLower(strings.TrimSpace(q))
	if r := []rune(q); len(r) > MaxSourceQueryRunes {
		q = string(r[:MaxSourceQueryRunes])
	}
	return q
}

// SourcesScoped lists the package sources seen on the hosts in sc, sorted and paged in SQL.
func (s *Store) SourcesScoped(ctx context.Context, sc Scope, f SourceFilter) (SourceList, error) {
	var out SourceList
	q := sourceQuery(f.Query)
	where := ` FROM out_of_distro o WHERE ` + hostScopeSQL("o.host", "?1") + ` AND (?2='' OR (instr(lower(o.source),?2)>0 OR instr(lower(o.origin),?2)>0 OR instr(lower(o.repo),?2)>0))`
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT o.source)`+where, sc.json(), q).Scan(&out.Total); err != nil { // #nosec G202 -- constant fragments, values bound
		return out, err
	}
	limit := f.Limit
	if limit < 1 || limit > MaxContainerImagesPageSize {
		limit = MaxContainerImagesPage
	}
	var err error
	out.Rows, err = queryAll(ctx, s.db, `SELECT o.source, MIN(o.origin), MIN(o.repo), MIN(o.label), COUNT(DISTINCT o.host) AS hosts, COUNT(DISTINCT o.name) AS packages, COUNT(DISTINCT o.name||char(0)||o.version)`+where+ // #nosec G202 -- constant fragments, values bound
		` GROUP BY o.source ORDER BY `+sourceOrder(f.Sort, f.Desc)+` LIMIT ?3 OFFSET ?4`,
		func(r *sql.Rows, v *SourceRow) error {
			if err := r.Scan(&v.Source, &v.Origin, &v.Repo, &v.Label, &v.Hosts, &v.Packages, &v.Versions); err != nil {
				return err
			}
			v.Title = SourceTitle(v.Source)
			v.RawOrigin = v.Origin
			if v.Origin == v.Source || v.Origin == "" {
				v.Origin = ""
			}
			return nil
		},
		sc.json(), q, limit, max(f.Offset, 0))
	if err != nil {
		return out, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(origin_state<>'ok'),0) FROM hosts h WHERE `+hostScopeSQL("h.name", "?1"), sc.json()).Scan(&out.Hosts, &out.NoOrigin) // #nosec G202 -- constant fragment
	return out, err
}

// SourceHostRow is one host that has packages from a source.
type SourceHostRow struct {
	Host     string
	Packages int
}

// SourcePackageRow is one package of a source with the hosts that have it.
type SourcePackageRow struct {
	Name     string
	Hosts    int
	Versions int    // distinct versions installed
	Version  string // the smallest version text, shown when Versions is 1
}

// SourceDetail is the answer of SourceDetailScoped: the counts of one source and one page of
// its hosts or its packages.
type SourceDetail struct {
	Origin           string // the source name (SourceName)
	Title            string
	RawOrigin, Repo  string // the apt origin and the repository, when they differ from the name
	Label, AnyOrigin string // Release label and the origin in any case, for the known-source match
	Found            bool
	Hosts, Packages  int
	Total            int // rows of the table asked for (all pages)
	HostRows         []SourceHostRow
	PackageRows      []SourcePackageRow
}

// SourceDetailScoped reads one source. tab is "hosts" or "packages" (the table filled); sort is
// "name" (default) or "count" ("packages" / "hosts"); desc reverses it.
func (s *Store) SourceDetailScoped(ctx context.Context, sc Scope, origin, tab, sort string, desc bool, offset, limit int) (SourceDetail, error) {
	d := SourceDetail{Origin: origin, Title: SourceTitle(origin)}
	where := ` FROM out_of_distro o WHERE o.source=?2 AND ` + hostScopeSQL("o.host", "?1")
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT o.host), COUNT(DISTINCT o.name)`+where, sc.json(), origin).Scan(&d.Hosts, &d.Packages); err != nil { // #nosec G202 -- constant fragments, values bound
		return d, err
	}
	if d.Hosts == 0 {
		return d, nil
	}
	d.Found = true
	if err := s.db.QueryRowContext(ctx, `SELECT MIN(o.origin), MIN(o.repo), MIN(o.label)`+where, sc.json(), origin).Scan(&d.RawOrigin, &d.Repo, &d.Label); err != nil { // #nosec G202 -- constant fragments, values bound
		return d, err
	}
	d.AnyOrigin = d.RawOrigin
	if d.RawOrigin == origin {
		d.RawOrigin = ""
	}
	if limit < 1 || limit > MaxContainerImagesPageSize {
		limit = MaxContainerImagesPage
	}
	dir := map[bool]string{false: "ASC", true: "DESC"}[desc]
	var err error
	if tab == "packages" {
		d.Total = d.Packages
		order := "lower(name) " + dir + ", name " + dir
		if sort == "count" {
			order = "hosts " + dir + ", name ASC"
		} else if sort == "versions" {
			order = "versions " + dir + ", name ASC"
		}
		d.PackageRows, err = queryAll(ctx, s.db, `SELECT o.name, COUNT(DISTINCT o.host) AS hosts, COUNT(DISTINCT o.version) AS versions, MIN(o.version) AS version`+where+ // #nosec G202 -- constant fragments, values bound
			` GROUP BY o.name ORDER BY `+order+` LIMIT ?3 OFFSET ?4`,
			func(r *sql.Rows, v *SourcePackageRow) error {
				return r.Scan(&v.Name, &v.Hosts, &v.Versions, &v.Version)
			},
			sc.json(), origin, limit, max(offset, 0))
		return d, err
	}
	d.Total = d.Hosts
	order := "lower(host) " + dir + ", host " + dir
	if sort == "count" {
		order = "packages " + dir + ", lower(host) ASC, host ASC"
	}
	d.HostRows, err = queryAll(ctx, s.db, `SELECT o.host, COUNT(DISTINCT o.name) AS packages`+where+ // #nosec G202 -- constant fragments, values bound
		` GROUP BY o.host ORDER BY `+order+` LIMIT ?3 OFFSET ?4`,
		func(r *sql.Rows, v *SourceHostRow) error { return r.Scan(&v.Host, &v.Packages) },
		sc.json(), origin, limit, max(offset, 0))
	return d, err
}

// HostOutOfDistroScoped lists the packages of a host in sc that no distro archive carries, with their
// origin, label and repository (empty for older agents). Nil when the host is outside sc.
func (s *Store) HostOutOfDistroScoped(ctx context.Context, sc Scope, host string) ([]inventory.OutOfDistro, error) {
	ok, err := s.hostVisible(ctx, sc, host)
	if !ok || err != nil {
		return nil, err
	}
	return s.outOfDistroOf(ctx, host)
}

func scanOutOfDistro(r *sql.Rows, p *inventory.OutOfDistro) error {
	return r.Scan(&p.Name, &p.Version, &p.Origin, &p.Label, &p.Repo)
}

// outOfDistroOf reads the out_of_distro rows of a host, ordered by origin and name.
func (s *Store) outOfDistroOf(ctx context.Context, host string) ([]inventory.OutOfDistro, error) {
	const q = `SELECT name,version,origin,label,repo FROM out_of_distro WHERE host=? ORDER BY origin,name`
	return queryAll(ctx, s.q(), q, scanOutOfDistro, host)
}
