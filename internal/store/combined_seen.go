package store

import (
	"context"
	"database/sql"
	"slices"
)

// pickSeenDates skips whole first-seen dates using the small count rows. Within
// a date the normal urgency blocks apply, including exceptions in their real
// state. The date index limits the stream predicate to the dates of this page.
func (s *Store) pickSeenDates(ctx context.Context, f CombinedFilter, from, to int, hs *hostStream, x []pageRow) ([]pageRow, error) {
	_, args := f.where(false)
	args = args[:9:9]
	cond := ""
	if f.Priority != "" {
		cond += ` AND c.tier_rank=?10`
		args = rowArgs(args, 10, TierRank(f.Priority))
	}
	switch f.Fix {
	case FixAvailable:
		cond += ` AND c.hasfix=1`
	case FixNone:
		cond += ` AND c.hasfix=0`
	}
	if f.parkCutoff != "" && f.Fix != FixNone && f.Fix != FixParked {
		cond += ` AND (c.hasfix=1 OR c.first_seen>=?22)`
		args = rowArgs(args, 22, f.parkCutoff)
	}
	type dateCount struct {
		date string
		n    int
	}
	rs, err := queryAll(ctx, s.q(), `SELECT c.first_seen,SUM(c.n) FROM finding_group_counts c WHERE `+countFilterSQL()+cond+` GROUP BY c.first_seen`, func(r *sql.Rows, x *dateCount) error { return r.Scan(&x.date, &x.n) }, args...)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, r := range rs {
		counts[r.date] = r.n
	}
	// The count table includes exceptions in their base state; remove them
	// before adding the kept exceptions in their actual state.
	for date, n := range hs.excSeen {
		counts[date] -= n
	}
	xs := map[string][]pageRow{}
	for _, r := range x {
		counts[r.seen]++
		xs[r.seen] = append(xs[r.seen], r)
	}
	dates := make([]string, 0, len(counts))
	for d, n := range counts {
		if n > 0 {
			dates = append(dates, d)
		}
	}
	slices.Sort(dates)
	if f.Desc {
		slices.Reverse(dates)
	}
	var out []pageRow
	pos := 0
	for _, d := range dates {
		n := counts[d]
		start := pos
		pos += n
		if pos <= from {
			continue
		}
		if start >= to {
			break
		}
		h := *hs
		h.byCount = false
		h.pred = nil
		// Keep the date beyond the block slots (?14..?18) and search (?20).
		h.where = ` INDEXED BY finding_groups_seen` + hs.where + ` AND g.first_seen=?21`
		h.args = rowArgs(hs.args, 21, d)
		cf := f
		cf.Sort = ""
		cf.Desc = false
		rows, err := s.pickFine(ctx, cf, max(0, from-start), min(n, to-start)-max(0, from-start), n, &h, nil, xs[d])
		if err != nil {
			return nil, err
		}
		out = append(out, rows...)
	}
	return out, nil
}
