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
	// Class is what the agent says the path is (inventory.PathOwnScript ...); "" = unknown software.
	Class string
	// NHosts is the exact number of hosts in scope; Hosts holds the first hostsMax by name.
	NHosts int
	Hosts  []string
	// Confirmed are the confirmations of an admin that cover the item on some of its hosts.
	Confirmed []UnmanagedConfirmed
}

// UnmanagedConfirmed is a confirmation that covers NHosts hosts of an item. Checked: the NVD data of its product was
// fetched, so the NVD match checks it.
type UnmanagedConfirmed struct {
	ID      int64
	Product string
	Version string
	NHosts  int
	Checked bool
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
	// NoFiles and NoProcs count the hosts in scope without the list of files or of programs.
	NoFiles, NoProcs int
	// Classified lists the files the agent classified (own script, Compose project, data folder): not third-party software and
	// not in any count above. At most UnmanagedClassifiedMax rows, sorted by class and path; ClassifiedTotal is the exact number.
	Classified      []UnmanagedItem
	ClassifiedTotal int
}

// UnmanagedClassifiedMax bounds the list of classified files on the page.
const UnmanagedClassifiedMax = 200

const unmanagedBase = `unmanaged u JOIN hosts h ON h.name=u.host
 WHERE ` + `(?1='` + allJSON + `' OR h.tenant_id IN (SELECT value FROM json_each(?1)))
 AND ((u.kind='file' AND h.files_state='ok') OR (u.kind='process' AND h.procs_state='ok'))
 AND NOT ` + moduleExplainsSQL

// unmanagedLive is the unknown software: a classified file is not in it.
const unmanagedLive = unmanagedBase + ` AND u.class=''`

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
		sc.json()).Scan(&pg.Files, &pg.Procs); err != nil {
		return pg, err
	}
	if err := s.db.QueryRowContext(ctx, `SELECT
 COUNT(*) FILTER (WHERE h.files_state='ok' OR h.procs_state='ok'),
 COUNT(*) FILTER (WHERE h.files_state<>'ok' AND h.procs_state<>'ok'),
 COUNT(*) FILTER (WHERE h.files_state<>'ok'), COUNT(*) FILTER (WHERE h.procs_state<>'ok')
 FROM hosts h WHERE ?1='`+allJSON+`' OR h.tenant_id IN (SELECT value FROM json_each(?1))`, sc.json()).Scan(&pg.HostsKnown, &pg.HostsUnknown, &pg.NoFiles, &pg.NoProcs); err != nil {
		return pg, err
	}
	where := ` AND (?2='' OR u.kind=?2) AND u.path LIKE ?3 ESCAPE '\' COLLATE NOCASE`
	args := []any{sc.json(), kind, like}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM `+unmanagedLive+where+` GROUP BY u.kind, u.path)`, args...).Scan(&pg.Total); err != nil {
		return pg, err
	}
	if err := s.unmanagedClassified(ctx, sc, &pg, kind, like, hostsMax); err != nil {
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
	items, err := queryAll(ctx, s.db, `SELECT u.kind, u.path, COUNT(*) FROM `+unmanagedLive+where+` GROUP BY u.kind, u.path ORDER BY `+order+dir+`, u.path COLLATE NOCASE, u.kind LIMIT `+itoa(limit)+` OFFSET `+itoa(offset),
		func(r *sql.Rows, it *UnmanagedItem) error { return r.Scan(&it.Kind, &it.Path, &it.NHosts) }, args...)
	if err != nil {
		return pg, err
	}
	if err := s.unmanagedHosts(ctx, sc, items, false, hostsMax); err != nil {
		return pg, err
	}
	if err := s.unmanagedConfirmed(ctx, sc, items); err != nil {
		return pg, err
	}
	pg.Items = items
	return pg, nil
}

// unmanagedHosts fills Hosts of each item: the first hostsMax hosts by name, one read for all items. classified says whether
// the items are classified files or unknown software (the same path can be both on different hosts).
func (s *Store) unmanagedHosts(ctx context.Context, sc Scope, items []UnmanagedItem, classified bool, hostsMax int) error {
	if len(items) == 0 {
		return nil
	}
	// classified items are grouped by class and path, the others by kind and path (their class is ""): the key holds all
	// three, so that one path with two classes keeps the hosts of each.
	keys := make([][2]string, 0, len(items))
	idx := make(map[[3]string]int, len(items))
	for i, it := range items {
		keys = append(keys, [2]string{it.Kind, it.Path})
		idx[[3]string{it.Kind, it.Path, it.Class}] = i
	}
	kj, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	type hostRow struct{ kind, path, class, host string }
	cond := ` AND u.class=''`
	if classified {
		cond = ` AND u.class<>''`
	}
	rows, err := queryAll(ctx, s.db, `SELECT u.kind, u.path, u.class, u.host FROM `+unmanagedBase+cond+`
 AND (u.kind, u.path) IN (SELECT json_extract(value,'$[0]'), json_extract(value,'$[1]') FROM json_each(?2))
 ORDER BY u.kind, u.path, u.host COLLATE NOCASE`,
		func(r *sql.Rows, x *hostRow) error { return r.Scan(&x.kind, &x.path, &x.class, &x.host) }, sc.json(), string(kj))
	if err != nil {
		return err
	}
	for _, x := range rows {
		i, ok := idx[[3]string{x.kind, x.path, x.class}]
		if !ok {
			continue // a class of this path that is not on this page
		}
		if len(items[i].Hosts) < hostsMax {
			items[i].Hosts = append(items[i].Hosts, x.host)
		}
	}
	return nil
}

// unmanagedClassified fills the classified files of the page (not for the kind "process": only files have a class).
func (s *Store) unmanagedClassified(ctx context.Context, sc Scope, pg *UnmanagedPage, kind, like string, hostsMax int) error {
	if kind == UnmanagedProcess {
		return nil
	}
	const where = ` AND u.kind='file' AND u.class<>'' AND u.path LIKE ?2 ESCAPE '\' COLLATE NOCASE`
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM `+unmanagedBase+where+` GROUP BY u.class, u.path)`, sc.json(), like).Scan(&pg.ClassifiedTotal); err != nil { // #nosec G202 -- constant fragments, every value is bound
		return err
	}
	items, err := queryAll(ctx, s.db, `SELECT u.kind, u.class, u.path, COUNT(*) FROM `+unmanagedBase+where+` GROUP BY u.class, u.path ORDER BY u.class, u.path COLLATE NOCASE LIMIT `+itoa(UnmanagedClassifiedMax), // #nosec G202 -- constant fragments, every value is bound
		func(r *sql.Rows, it *UnmanagedItem) error { return r.Scan(&it.Kind, &it.Class, &it.Path, &it.NHosts) }, sc.json(), like)
	if err != nil {
		return err
	}
	if err := s.unmanagedHosts(ctx, sc, items, true, hostsMax); err != nil {
		return err
	}
	pg.Classified = items
	return nil
}

// unmanagedConfirmed fills Confirmed of each item, one read for all items.
func (s *Store) unmanagedConfirmed(ctx context.Context, sc Scope, items []UnmanagedItem) error {
	keys := make([][2]string, 0, len(items))
	idx := make(map[[2]string]int, len(items))
	for i, it := range items {
		keys = append(keys, [2]string{it.Kind, it.Path})
		idx[[2]string{it.Kind, it.Path}] = i
	}
	kj, err := json.Marshal(keys)
	if err != nil {
		return err
	}
	type row struct {
		kind, path string
		c          UnmanagedConfirmed
	}
	rows, err := queryAll(ctx, s.db, `SELECT u.kind, u.path, c.id, c.product, c.version, COUNT(DISTINCT u.host),
 EXISTS (SELECT 1 FROM feed_state fs WHERE fs.name='`+FeedPrefixNVD+`'||c.cpe_part||':'||c.cpe_vendor||':'||c.cpe_product AND fs.last_ok<>'')
 FROM unmanaged_confirmations c JOIN unmanaged u ON `+confCovers+` AND c.id=(`+confPickSQL+`) JOIN hosts h ON h.name=u.host
 WHERE (?1='`+allJSON+`' OR h.tenant_id IN (SELECT value FROM json_each(?1)))
 AND (u.kind, u.path) IN (SELECT json_extract(value,'$[0]'), json_extract(value,'$[1]') FROM json_each(?2))
 GROUP BY u.kind, u.path, c.id ORDER BY c.id`, func(r *sql.Rows, x *row) error {
		return r.Scan(&x.kind, &x.path, &x.c.ID, &x.c.Product, &x.c.Version, &x.c.NHosts, &x.c.Checked)
	}, sc.json(), string(kj))
	if err != nil {
		return err
	}
	for _, x := range rows {
		if i, ok := idx[[2]string{x.kind, x.path}]; ok {
			items[i].Confirmed = append(items[i].Confirmed, x.c)
		}
	}
	return nil
}
