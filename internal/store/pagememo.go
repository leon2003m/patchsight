package store

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// pageMemo keeps the answers of a few large history reads for a short time (docs/SCALE.md, section 30).
//
// The trends page reads the lives of a whole year, and the open-on-a-day page groups every open
// life of the fleet. Both took 1 to 3 seconds on a warm database and tens of seconds on a cold
// one, and every reload paid the whole cost again, also when the browser had gone away. The
// memo gives each key one computation at a time (single flight): every other request for the
// key waits for it, and a request that stops waiting does not stop it. The result is kept for
// ttl, so a reload or the next user gets it at once. A failed computation is not kept.
//
// The memo is off (nil) unless SetPageMemo turned it on, so the tests always read the tables.
type pageMemo struct {
	ttl time.Duration
	mu  sync.Mutex
	m   map[string]*memoEntry
	bg  chan struct{} // limits the computations that run at the same time
}

type memoEntry struct {
	done chan struct{}
	val  any
	err  error
	at   time.Time
	prev *memoEntry // the answer this entry replaces; served while the new one is computed
}

// memoStaleFactor: an answer older than ttl but younger than ttl*memoStaleFactor is served at once while a new
// one is computed in the background.
const memoStaleFactor = 5

// pageMemoMax is the number of keys kept; at the limit the oldest finished entry goes.
const pageMemoMax = 64

// pageMemoRun is the time limit of one computation.
const pageMemoRun = 2 * time.Minute

// SetPageMemo keeps the answers of HistoryTrends and HistoryOpenCVEsOnDay for ttl (0 = off).
// Call it before the handle serves requests.
func (s *Store) SetPageMemo(ttl time.Duration) {
	if ttl <= 0 {
		s.memo = nil
		return
	}
	s.memo = &pageMemo{ttl: ttl, m: map[string]*memoEntry{}, bg: make(chan struct{}, 2)}
}

// memoDo returns the kept answer for key, or runs fn once for all callers of the key. With the memo off it calls fn.
func memoDo[T any](ctx context.Context, p *pageMemo, key string, fn func(context.Context) (T, error)) (T, error) {
	return memoDoFor(ctx, p, 0, key, fn)
}

// memoDoFor is memoDo with an own keeping time (0 = the ttl of the memo).
func memoDoFor[T any](ctx context.Context, p *pageMemo, ttl time.Duration, key string, fn func(context.Context) (T, error)) (T, error) {
	if p == nil {
		return fn(ctx)
	}
	var zero T
	prio := ttl > 0 // a read with its own keeping time is a front page read: it never queues behind the large ones
	if !prio {
		ttl = p.ttl
	}
	p.mu.Lock()
	e := p.m[key]
	var stale *memoEntry // an old good answer that may be served while a new one is computed
	if e != nil {
		select {
		case <-e.done:
			if e.err != nil || time.Since(e.at) > ttl {
				if e.err == nil && time.Since(e.at) <= ttl*memoStaleFactor {
					stale = e
				}
				e = nil // failed or too old: compute again
			}
		default: // still running: wait for it, or serve the old answer that it replaces
			if e.prev != nil && time.Since(e.prev.at) <= ttl*memoStaleFactor {
				if v, ok := e.prev.val.(T); ok {
					p.mu.Unlock()
					return v, nil
				}
				// an old answer of another type (a key reused for a different T): wait for the new one
			}
		}
	}
	if e == nil {
		e = &memoEntry{done: make(chan struct{}), prev: stale}
		if len(p.m) >= pageMemoMax {
			p.dropOldest()
		}
		p.m[key] = e
		go func() {
			defer close(e.done)
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pageMemoRun)
			defer cancel()
			if !prio {
				select {
				case p.bg <- struct{}{}:
					defer func() { <-p.bg }()
				case <-rctx.Done():
					e.err = rctx.Err()
					return
				}
			}
			v, err := fn(rctx)
			e.val, e.err, e.at = v, err, time.Now()
			p.mu.Lock()
			if err != nil && e.prev != nil { // the read failed: the old answer stays the answer
				e.val, e.err, e.at = e.prev.val, nil, e.prev.at
			}
			e.prev = nil // no chain of old answers
			p.mu.Unlock()
		}()
	}
	if stale != nil {
		if v, ok := stale.val.(T); ok {
			p.mu.Unlock()
			return v, nil
		}
		// an old answer of another type: fall through and wait for the new one
	}
	p.mu.Unlock()
	select {
	case <-e.done:
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	if e.err != nil {
		return zero, e.err
	}
	v, ok := e.val.(T)
	if !ok {
		return zero, fmt.Errorf("pagememo: key %q holds a %T, not the requested type", key, e.val)
	}
	return v, nil
}

// dropOldest removes the entry with the oldest finished time (or any finished one). Caller holds mu.
func (p *pageMemo) dropOldest() {
	var oldK string
	var oldAt time.Time
	for k, e := range p.m {
		select {
		case <-e.done:
			if oldK == "" || e.at.Before(oldAt) {
				oldK, oldAt = k, e.at
			}
		default:
		}
	}
	if oldK != "" {
		delete(p.m, oldK)
	}
}
