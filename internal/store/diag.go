package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
)

// FindingCount is the number of open host OS findings of one host, ecosystem
// and severity.
type FindingCount struct {
	Host, Ecosystem, Severity string
	N                         int
}

// FindingCounts returns the host OS finding counts grouped by host, ecosystem
// and severity (read-only; container image findings are not included). The
// unit is one CVE per source build (groupedSQL), like every other count. It
// serves the optional diagnostics snapshot.
func (s *Store) FindingCounts(ctx context.Context) ([]FindingCount, error) {
	return queryAll(ctx, s.db, `SELECT host, ecosystem, CASE sevrank WHEN 0 THEN 'CRITICAL' WHEN 1 THEN 'HIGH' WHEN 2 THEN 'MEDIUM' WHEN 3 THEN 'LOW' ELSE 'UNKNOWN' END AS sev, COUNT(*)
 FROM (`+groupedSQL+`) GROUP BY host, ecosystem, sevrank ORDER BY host, ecosystem, sevrank`,
		func(r *sql.Rows, c *FindingCount) error { return r.Scan(&c.Host, &c.Ecosystem, &c.Severity, &c.N) }, s.nowStr())
}

// HostContainers returns the containers of a host with their image scan
// results (the same view as HostDetail.ContainerViews), without loading the
// rest of the host.
func (s *Store) HostContainers(ctx context.Context, host string) ([]ContainerView, error) {
	return s.containerViews(ctx, host)
}

// CVEAggCell is one decoded cell of a cve_agg row: where the finding lives, its
// class, and the finding count per host name.
type CVEAggCell struct {
	Location string // host | container
	Tier     string
	Severity string
	Fix      string // none | os package | image | manual
	Remote   bool
	Vector   string
	Impact   string
	Hosts    []CVEAggHost
}

// CVEAggHost is the finding count of one host in a cell.
type CVEAggHost struct {
	Host string
	N    int64
}

// CVEAggRow is one decoded cve_agg row (the cells are what plain SQL cannot read).
type CVEAggRow struct {
	Scope, Vuln string
	N, Hosts    int64
	Cells       []CVEAggCell
}

// DecodeCVEAgg reads and decodes the cve_agg rows of a CVE in every scope (or in
// the one scope sc when not empty). Read-only; a row that does not decode is an error.
func (s *Store) DecodeCVEAgg(ctx context.Context, vuln, sc string) ([]CVEAggRow, error) {
	names, err := queryAll(ctx, s.q(), `SELECT hid,name FROM host_ids`, func(r *sql.Rows, x *struct {
		id int64
		n  string
	}) error {
		return r.Scan(&x.id, &x.n)
	})
	if err != nil {
		return nil, err
	}
	byID := make(map[int64]string, len(names))
	for _, n := range names {
		byID[n.id] = n.n
	}
	type raw struct {
		sc       string
		n, hosts int64
		cells    []byte
	}
	rs, err := queryAll(ctx, s.q(), `SELECT sc,n,hosts,cells FROM cve_agg WHERE vuln_id=?1 AND (?2='' OR sc=?2) ORDER BY sc`,
		func(r *sql.Rows, x *raw) error { return r.Scan(&x.sc, &x.n, &x.hosts, &x.cells) }, vuln, sc)
	if err != nil {
		return nil, err
	}
	fixName := []string{"none", "os package", "image", "manual"}
	var out []CVEAggRow
	for _, r := range rs {
		cs, err := decodeCells(r.cells)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", r.sc, vuln, err)
		}
		row := CVEAggRow{Scope: r.sc, Vuln: vuln, N: r.n, Hosts: r.hosts}
		keys := make([]cellKey, 0, len(cs))
		for k := range cs {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, cellKey.compare)
		for _, k := range keys {
			c := CVEAggCell{Location: []string{"host", "container"}[min(int(k.loc), 1)], Tier: tierName(int(k.tier)), Severity: severityOf(int(k.sev)),
				Remote: k.rem != 0, Vector: k.vec, Impact: k.imp}
			if int(k.kind) < len(fixName) {
				c.Fix = fixName[k.kind]
			}
			ids := make([]int64, 0, len(cs[k]))
			for id := range cs[k] {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			for _, id := range ids {
				name := byID[id]
				if name == "" {
					name = fmt.Sprintf("#%d", id)
				}
				c.Hosts = append(c.Hosts, CVEAggHost{name, cs[k][id]})
			}
			row.Cells = append(row.Cells, c)
		}
		out = append(out, row)
	}
	return out, nil
}
