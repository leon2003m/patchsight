package store

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"time"
)

// The kept funnel of filtered requests.
//
// The funnel ignores the search text and the flag filters (funnelFilter), so for a search it is the same on
// every page, sort and word, yet it costs a second read of the exception rows and the computation itself. The
// stored header (header_store.go) covers the view without a filter only. So the funnel of a filtered request
// is kept in memory: while no commit changed the database (PRAGMA data_version) and the clock has not passed the
// first assessment expiry. Everything else it depends on (scope, the funnel filter with its park cutoff, the
// page of the lists and the configuration) is in the key.

// useFunnelMemo lets filtered requests read the kept funnel (the tests switch it off to compute it).
var useFunnelMemo = true

type funnelKept struct {
	fn          Funnel
	from, until time.Time // the clock range in which no assessment expires
}

// funnelMemoKey is the key of the kept funnel of the prepared filter f (scope and park cutoff set).
func (s *Store) funnelMemoKey(sc Scope, f CombinedFilter, pg FunnelPages) string {
	ff := funnelFilter(f)
	return fmt.Sprintf("funnel\x00%#v\x00%q %#v %q %t %q\x00%#v\x00%s %t %g",
		sc, ff.Host, ff.Hosts, ff.Location, ff.Park, ff.parkCutoff, pg, s.rollupSig(), s.vexOn, s.vexEPSS)
}

// keptFunnel returns the kept funnel of key, and the data version to keep a new one at (ok=false: nothing may
// be kept).
func (s *Store) keptFunnel(ctx context.Context, key string) (fn Funnel, hit bool, dv int64, ok bool) {
	if !useFunnelMemo || !useDVMemo || s.txq != nil {
		return Funnel{}, false, 0, false
	}
	h := s.rowColsHolder()
	_, dv, ok = h.state(ctx, s.path)
	if !ok {
		return Funnel{}, false, 0, false
	}
	if e, found := h.getDV(key); found && e.dv == dv {
		if k, isK := e.val.(funnelKept); isK {
			if now := s.now(); !now.Before(k.from) && now.Before(k.until) {
				return cloneFunnel(k.fn), true, dv, true
			}
		}
	}
	return Funnel{}, false, dv, true
}

// cloneFunnel copies the lists and the map of f: the caller and the kept value do not share them.
func cloneFunnel(f Funnel) Funnel {
	f.Updates, f.Images, f.Sev = slices.Clone(f.Updates), slices.Clone(f.Images), maps.Clone(f.Sev)
	return f
}

// funnelCached is funnel through the kept value, for the requests whose funnel does not share the exception
// rows of the page (a search or a flag filter). x is the read of the exception rows of funnelFilter(f) that was
// started before (nil: funnel reads them itself). The kept value belongs to the data version and time at which
// that read started: a commit after it must not be hidden.
func (s *Store) funnelCached(ctx context.Context, sc Scope, f CombinedFilter, pg FunnelPages, x *funnelExc) (Funnel, error) {
	key := s.funnelMemoKey(sc, f, pg)
	fn, hit, dv, keep := s.keptFunnel(ctx, key)
	if hit {
		return fn, nil
	}
	from := s.now()
	if x != nil {
		from, dv, keep = x.from, x.dv, x.keep
	}
	until := time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)
	if keep {
		var next sql.NullString
		if err := s.q().QueryRowContext(ctx, `SELECT MIN(expires_at) FROM assessments WHERE expires_at>?1`, from.UTC().Format(expiryLayout)).Scan(&next); err != nil {
			return Funnel{}, err
		}
		if next.String != "" {
			t, err := time.Parse(expiryLayout, next.String)
			if err != nil {
				return Funnel{}, err
			}
			until = t
		}
	}
	var rows []excRow
	have := false
	if x != nil {
		var err error
		if rows, err = x.wait(); err != nil {
			return Funnel{}, err
		}
		have = true
	}
	fn, err := s.funnel(ctx, sc, f, rows, have, pg)
	if err != nil || !keep {
		return fn, err
	}
	h := s.rowColsHolder()
	if _, dv2, ok := h.state(ctx, s.path); ok && dv2 == dv { // else a commit came in while computing
		h.storeDV(key, dvEntry{dv: dv, val: funnelKept{fn: cloneFunnel(fn), from: from, until: until}})
	}
	return fn, nil
}
