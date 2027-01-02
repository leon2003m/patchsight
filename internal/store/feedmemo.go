package store

import "context"

// Memory of the exploit feed values (KEV and EPSS) that the CVE view reads for every CVE of its rows.
// A page of a search or filter reads them for 20,000 CVEs (0.1 s through SQLite). The values of the
// CVEs that were asked for are kept until a write of the tables kev or epss changes the number that the
// triggers of migration 0120 keep in rowcols_dirty (kinds 'k' and 'e'). The number is read before the
// values, so a write that commits in between only makes the memory older than its number says.

// feedVal is what feedOf takes from the two feed tables for one CVE.
type feedVal struct {
	score       float64
	kev, ransom bool
}

// feedMemoMax is the number of CVEs the memory holds (it starts again above it).
const feedMemoMax = 400_000

type feedMemo struct {
	kev, epss int64
	vals      map[string]feedVal
	act       map[string]bool // the act-now CVEs (actCVEs) at actFloor; callers must not change it
	actFloor  float64
}

// feedVersions reads the numbers of the feed tables (0 when a table was never written).
func (s *Store) feedVersions(ctx context.Context) (kev, epss int64, ok bool) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind,ver FROM rowcols_dirty WHERE kind IN ('k','e') AND key=''`)
	if err != nil {
		return 0, 0, false
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var v int64
		if rows.Scan(&k, &v) != nil {
			return 0, 0, false
		}
		if k == "k" {
			kev = v
		} else {
			epss = v
		}
	}
	return kev, epss, rows.Err() == nil
}

// feedVals returns the feed values of ids. A CVE that is on neither feed has the zero value.
func (s *Store) feedVals(ctx context.Context, ids []string) (map[string]feedVal, error) {
	out := make(map[string]feedVal, len(ids))
	memo := s.txq == nil
	var kv, ev int64
	if memo {
		kv, ev, memo = s.feedVersions(ctx)
	}
	var miss []string
	h := s.rowColsHolder()
	if memo {
		h.mu.Lock()
		if h.feed == nil || h.feed.kev != kv || h.feed.epss != ev || len(h.feed.vals) > feedMemoMax {
			h.feed = &feedMemo{kev: kv, epss: ev, vals: map[string]feedVal{}}
		}
		for _, id := range ids {
			if v, ok := h.feed.vals[id]; ok {
				out[id] = v
			} else {
				miss = append(miss, id)
			}
		}
		h.mu.Unlock()
	} else {
		miss = ids
	}
	if len(miss) == 0 {
		return out, nil
	}
	kev, err := s.KEVOf(ctx, miss)
	if err != nil {
		return nil, err
	}
	epss, err := s.EPSSOf(ctx, miss)
	if err != nil {
		return nil, err
	}
	fresh := make(map[string]feedVal, len(miss))
	for _, id := range miss {
		k, on := kev[id]
		fresh[id] = feedVal{score: epss[id].Score, kev: on, ransom: on && k.Ransomware}
	}
	for id, v := range fresh {
		out[id] = v
	}
	if memo {
		h.mu.Lock()
		if h.feed != nil && h.feed.kev == kv && h.feed.epss == ev {
			for id, v := range fresh {
				h.feed.vals[id] = v
			}
		}
		h.mu.Unlock()
	}
	return out, nil
}
