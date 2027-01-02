package store

import (
	"context"
)

// useHostsPageSQL lets the tests switch the SQL page of the host list off, to compare it with the old path
// (every host is built, then cut in Go).
var useHostsPageSQL = true

// ListHostsPageScoped returns one page of the hosts in sc in the order of ListHostsScoped (by name) and the
// number of hosts in sc. The page is cut in SQL (the host name is the primary key of hosts): the rollups, IPs
// and counts are read for the hosts of the page only (Scope.names), not for every host. The rows are equal to
// the same slice of ListHostsScoped.
func (s *Store) ListHostsPageScoped(ctx context.Context, sc Scope, offset, limit int) ([]HostSummary, int, error) {
	if !useHostsPageSQL {
		hs, err := s.ListHostsScoped(ctx, sc)
		if err != nil {
			return nil, 0, err
		}
		total := len(hs)
		offset = min(max(offset, 0), total)
		return hs[offset:min(total, offset+max(limit, 0))], total, nil
	}
	var total int
	if err := s.q().QueryRowContext(ctx, `SELECT COUNT(*) FROM hosts h WHERE `+sc.cond("h.name", "?1")+` AND `+notParkedSQL("h"), sc.with(sc.json())...).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset = min(max(offset, 0), total)
	names, err := queryAllStrings(ctx, s.q(), `SELECT h.name FROM hosts h WHERE `+sc.cond("h.name", "?1")+` AND `+notParkedSQL("h")+` ORDER BY h.name LIMIT `+itoa(max(limit, 0))+` OFFSET `+itoa(offset),
		sc.with(sc.json())...)
	if err != nil || len(names) == 0 {
		return nil, total, err
	}
	pg := sc
	pg.Tenants = append([]string(nil), sc.Tenants...)
	pg.names = hostsJSON(names)
	rolls, err := s.rollups(ctx, pg)
	if err != nil {
		return nil, 0, err
	}
	hs, err := s.listHosts(ctx, pg, rolls)
	if err != nil {
		return nil, 0, err
	}
	return hs, total, s.fillImageFixable(ctx, pg, hs)
}

func queryAllStrings(ctx context.Context, db querier, q string, args ...any) ([]string, error) {
	return queryAllPtrs(ctx, db, q, func(v *string) []any { return []any{v} }, args...)
}
