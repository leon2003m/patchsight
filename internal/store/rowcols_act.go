package store

import (
	"context"
	"database/sql"
)

// canFan reports whether a request may read in several goroutines: not inside a transaction (one
// connection), and only when the pool holds at least n idle connections. A pool that is cold (the first
// requests after the start) or small would open connections for the goroutines and each new connection
// parses the schema, or the goroutines would wait for each other's connection; the request then reads in
// order, as it did before.
func (s *Store) canFan(n int) bool {
	return s.txq == nil && s.db.Stats().Idle >= n
}

// WarmConns opens every connection the pool may hold and puts them back idle, so that the pages of a
// server that has just started can read in several goroutines (canFan). The program calls it for the read
// pool at start; a pool that was not warmed reads in order, which is correct and only slower.
func (s *Store) WarmConns(ctx context.Context) {
	n := s.db.Stats().MaxOpenConnections
	conns := make([]*sql.Conn, 0, n)
	for i := 0; i < n; i++ {
		c, err := s.db.Conn(ctx)
		if err != nil {
			break
		}
		var cnt int // reads the schema, which a new connection parses at its first statement
		if c.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master`).Scan(&cnt) != nil {
			_ = c.Close()
			break
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

// classCand is one row of a key class on the container side while the first rows are selected: the
// container (host and name) and the row of the copy.
type classCand struct {
	host, cont string
	i          int32
}

// colsForAct returns the copy for the act-now counts of the page header, which run for every filter. It
// never builds the copy from nothing (the stored counts answer those reads well enough): it uses the
// copy when that is current or can be brought up to date by the changed hosts. nil: read the tables.
func (s *Store) colsForAct(ctx context.Context, f CombinedFilter) *rowCols {
	if !useRowCols || f.Host != "" || f.CVE != "" || f.scope.host != "" {
		return nil
	}
	return s.colsGet(ctx, f, rowColsKeyedBuild)
}

// groupHostsOfCVEs lists the hosts with a group outside tier now, of one of the CVEs in ids, that the row
// filters of f pass (the answer of the SQL read in actHosts, from the copy). ok is false when the copy
// cannot answer: the tables answer then.
func (s *Store) groupHostsOfCVEs(ctx context.Context, f CombinedFilter, ids []string) (hosts []string, ok bool) {
	c := s.colsForAct(ctx, f)
	if c == nil {
		return nil, false
	}
	sel, err := s.selFor(ctx, c, f, true)
	if err != nil {
		return nil, false
	}
	rowColsReads.Add(1)
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	inIDs := make([]bool, len(c.vulns))
	for i, v := range c.vulns {
		inIDs[i] = want[v]
	}
	cutoff := f.parkCutoff
	hit := make([]bool, len(c.hosts))
	for i := range c.gCls {
		st := c.gSt[i]
		if !inIDs[c.gV[i]] || st>>stTier&3 == 0 || hit[c.gH[i]] || !sel.group(c, i) {
			continue
		}
		parked := 0
		if cutoff != "" && st>>stFix&1 == 0 && c.seen[c.gSeen[i]] < cutoff {
			parked = 1
		}
		if f.rowOK(int(st>>stTier&3), int(st>>stFix&1), parked) {
			hit[c.gH[i]] = true
		}
	}
	for h, y := range hit {
		if y {
			hosts = append(hosts, c.hosts[h])
		}
	}
	return hosts, true
}
