package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
)

// The fleet-wide list of software found outside the package manager (the "Unknown software"
// page). The rows are the same ones the Software tab of a host shows behind the "Unmanaged"
// origin filter (hostpages.go): files (patchsight.unmanaged.files) and running programs
// (patchsight.unmanaged.procs). They are NOT matched against any vulnerability data, so they
// are never "clean": the page that lists them says so.
//
// A host counts only when the state of the source is "ok" (the item was delivered and
// readable). A host whose item is missing or unreadable is counted apart as unknown, never as
// "nothing found". The table keeps no times: every refresh rewrites a host's rows, so there
// is no first or last seen.

// Sort keys of UnmanagedFleetScoped.
const (
	UnmanagedSortPath  = "path"
	UnmanagedSortKind  = "kind"
	UnmanagedSortHosts = "hosts"
)

// UnmanagedHostsListed is the number of host names read for a row of the list; the row still counts all of them.
// UnmanagedHostsAll is the bound of the expanded row (one item, every host).
const (
	UnmanagedHostsListed = 8
	UnmanagedHostsAll    = 5000
)

// UnmanagedItem is one file or program found outside the package manager, with the hosts that have it.
type UnmanagedItem struct {
	Kind, Path string
	// NHosts is the exact number of hosts in scope; Hosts holds the first hostsMax by name.
	NHosts int
	Hosts  []string
}

// UnmanagedPage is one page of UnmanagedFleetScoped.
type UnmanagedPage struct {
	Items []UnmanagedItem
	// Total is the number of distinct items that match the filter.
	Total int
	// Files and Procs count the distinct items of each kind (without the text filter): the numbers of the kind switch.
	Files, Procs int
	// HostsKnown counts the hosts in scope whose list of at least one kind was delivered; HostsUnknown the ones
	// that delivered neither: nothing is known about them.
	HostsKnown, HostsUnknown int
}

const unmanagedLive = `unmanaged u JOIN hosts h ON h.name=u.host
 WHERE ` + `(?1='` + allJSON + `' OR h.tenant_id IN (SELECT value FROM json_each(?1)))
 AND ((u.kind='file' AND h.files_state='ok') OR (u.kind='process' AND h.procs_state='ok'))`

// UnmanagedFleetScoped lists the distinct files and programs outside the package manager on the hosts in
// scope, with their host counts. kind is "", UnmanagedFile or UnmanagedProcess; query is a case-insensitive
// text the path contains. The list is sorted and paged in SQL.
func (s *Store) UnmanagedFleetScoped(ctx context.Context, sc Scope, kind, query, sortKey string, desc bool, limit, offset, hostsMax int) (UnmanagedPage, error) {
	var pg UnmanagedPage
	q := strings.TrimSpace(query)
	if r := []rune(q); len(r) > maxQueryRunes {
		q = string(r[:maxQueryRunes])
	}
	like := "%" + likeEscape(q) + "%"
	// the two counts of the kind switch ignore the kind and the text
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT CASE WHEN u.kind='file' THEN u.path END), COUNT(DISTINCT CASE WHEN u.kind='process' THEN u.path END) FROM `+unmanagedLive,
		sc.json()).Scan(&pg.Files, &pg.Procs); err != nil { // #nosec G202 -- constant fragments, every value is bound
		return pg, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT
 COUNT(*) FILTER (WHERE h.files_state='ok' OR h.procs_state='ok'),
 COUNT(*) FILTER (WHERE h.files_state<>'ok' AND h.procs_state<>'ok')
 FROM hosts h WHERE ?1='`+allJSON+`' OR h.tenant_id IN (SELECT value FROM json_each(?1))`, sc.json()).Scan(&pg.HostsKnown, &pg.HostsUnknown); err != nil {
		return pg, err
	}
	where := ` AND (?2='' OR u.kind=?2) AND u.path LIKE ?3 ESCAPE '\' COLLATE NOCASE`
	args := []any{sc.json(), kind, like}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM `+unmanagedLive+where+` GROUP BY u.kind, u.path)`, args...).Scan(&pg.Total); err != nil { // #nosec G202 -- constant fragments, every value is bound
		return pg, err
	}
	if pg.Total == 0 || offset >= pg.Total {
		return pg, nil
	}
	order := map[string]string{
		UnmanagedSortPath: `u.path COLLATE NOCASE`, UnmanagedSortKind: `u.kind`, UnmanagedSortHosts: `COUNT(*)`,
	}[sortKey]
	if order == "" {
		order, desc = `COUNT(*)`, true
	}
	dir := ` ASC`
	if desc {
		dir = ` DESC`
	}
	items, err := queryAll(ctx, s.db, `SELECT u.kind, u.path, COUNT(*) FROM `+unmanagedLive+where+` GROUP BY u.kind, u.path ORDER BY `+order+dir+`, u.path COLLATE NOCASE, u.kind LIMIT `+itoa(limit)+` OFFSET `+itoa(offset), // #nosec G202 -- constant fragments, every value is bound
		func(r *sql.Rows, it *UnmanagedItem) error { return r.Scan(&it.Kind, &it.Path, &it.NHosts) }, args...)
	if err != nil {
		return pg, err
	}
	// the first hosts of each row of the page: one read for the whole page
	keys := make([][2]string, 0, len(items))
	idx := make(map[[2]string]int, len(items))
	for i, it := range items {
		k := [2]string{it.Kind, it.Path}
		keys = append(keys, k)
		idx[k] = i
	}
	kj, err := json.Marshal(keys)
	if err != nil {
		return pg, err
	}
	type hostRow struct{ kind, path, host string }
	rows, err := queryAll(ctx, s.db, `SELECT u.kind, u.path, u.host FROM `+unmanagedLive+`
 AND (u.kind, u.path) IN (SELECT json_extract(value,'$[0]'), json_extract(value,'$[1]') FROM json_each(?2))
 ORDER BY u.kind, u.path, u.host COLLATE NOCASE`,
		func(r *sql.Rows, x *hostRow) error { return r.Scan(&x.kind, &x.path, &x.host) }, sc.json(), string(kj)) // #nosec G202 -- constant fragments, every value is bound
	if err != nil {
		return pg, err
	}
	for _, x := range rows {
		i := idx[[2]string{x.kind, x.path}]
		if len(items[i].Hosts) < hostsMax {
			items[i].Hosts = append(items[i].Hosts, x.host)
		}
	}
	pg.Items = items
	return pg, nil
}
