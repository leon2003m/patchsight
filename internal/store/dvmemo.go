package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
)

// dvEntry is a kept result of a read and the data version it was read at.
type dvEntry struct {
	dv   int64
	val  any
	fp   int64   // the sum of the write counters of the tables the read names (memover.go); only with deps
	deps *mvDeps // nil: the result is valid at its data version only
	used int64   // the tick of the last use (the eviction drops the least recently used)
}

// dvMemoMax bounds the kept results of one database file.
var dvMemoMax = 64

// useDVMemo lets the reads keep results (the tests switch it off to get the answer from the tables).
var useDVMemo = true

// memoAtVersion returns the result of read for key, kept while no commit changed the database
// (PRAGMA data_version, see rowcols.go). The read must depend on the stored tables and on key only:
// not on the clock and not on a value that key does not hold. The result is shared, so callers only
// read it. Inside a transaction, or when the version is not known, read runs each time.
func memoAtVersion[T any](ctx context.Context, s *Store, key string, read func() (T, error)) (T, error) {
	if s.txq != nil || !useDVMemo {
		return read()
	}
	h := s.rowColsHolder()
	_, dv, ok := h.state(ctx, s.path)
	if !ok {
		return read()
	}
	e, found := h.getDV(key)
	if found && e.dv == dv {
		if v, isT := e.val.(T); isT {
			return v, nil
		}
	}
	v, err := read()
	if err != nil {
		return v, err
	}
	if _, dv2, ok2 := h.state(ctx, s.path); !ok2 || dv2 != dv {
		return v, nil // a commit came in while reading: the result may be of either state
	}
	h.storeDV(key, dvEntry{dv: dv, val: v})
	return v, nil
}

// memoTables is memoAtVersion for a read of the tables named in sqls (the SQL texts the read runs). The result
// stays valid after a commit that wrote none of these tables (the write counters of memo_ver, memover.go). When a
// text names a table that has no counter, it is memoAtVersion. Everything else the read depends on must be in key.
func memoTables[T any](ctx context.Context, s *Store, key string, sqls []string, read func() (T, error)) (T, error) {
	if s.txq != nil || !useDVMemo {
		return read()
	}
	h := s.rowColsHolder()
	_, dv, ok := h.state(ctx, s.path)
	if !ok {
		return read()
	}
	e, found := h.getDV(key)
	if found && e.dv == dv {
		if v, isT := e.val.(T); isT {
			return v, nil
		}
	}
	sc, sn := h.mvState(ctx, dv)
	var deps *mvDeps
	if sc != nil {
		deps = sc.mergedDeps(sqls)
	}
	if deps == nil || !deps.ok {
		return memoAtVersion(ctx, s, key, read)
	}
	fp := sn.fp(deps, "")
	if found && e.deps != nil && e.fp == fp {
		if v, isT := e.val.(T); isT {
			h.mu.Lock()
			if cur, ok := h.dvm[key]; ok && cur.dv == e.dv {
				cur.dv = dv
				h.dvm[key] = cur
			}
			h.mu.Unlock()
			return v, nil
		}
	}
	v, err := read()
	if err != nil {
		return v, err
	}
	if _, dv2, ok2 := h.state(ctx, s.path); !ok2 || dv2 != dv {
		return v, nil // a commit came in while reading: the result may be of either state
	}
	h.storeDV(key, dvEntry{dv: dv, val: v, fp: fp, deps: deps})
	return v, nil
}

// getDV returns the kept entry of key and marks it as used now.
func (h *rowColsHolder) getDV(key string) (dvEntry, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.dvm[key]
	if ok {
		h.dvTick++
		e.used = h.dvTick
		h.dvm[key] = e
	}
	return e, ok
}

// storeDV keeps an entry. The memory is bounded: when it is full, the quarter of the entries that were used longest ago
// is dropped (a read whose key changes with every request must not push out the reads that keep hitting).
func (h *rowColsHolder) storeDV(key string, e dvEntry) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dvm == nil {
		h.dvm = map[string]dvEntry{}
	}
	if _, have := h.dvm[key]; !have && len(h.dvm) >= dvMemoMax {
		used := make([]int64, 0, len(h.dvm))
		for _, x := range h.dvm {
			used = append(used, x.used)
		}
		slices.Sort(used)
		cut := used[len(used)/4]
		for k, x := range h.dvm {
			if x.used <= cut {
				delete(h.dvm, k)
			}
		}
	}
	h.dvTick++
	e.used = h.dvTick
	h.dvm[key] = e
}

// queryAllMemo is queryAll through memoTables, keyed by the query text and the arguments. Only for a
// query that reads the stored tables and nothing else (a time that it needs is one of its arguments,
// so a new time is a new key); the caller does not change the rows.
func queryAllMemo[T any](ctx context.Context, s *Store, q string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	return memoTables(ctx, s, memoKeyOf(q, args), []string{q}, func() ([]T, error) { return queryAll(ctx, s.q(), q, scan, args...) })
}

// memoKeyOf is the key of a kept read: the query text and the values that the text reads.
func memoKeyOf(q string, args []any) string {
	var b strings.Builder
	b.WriteString(q)
	used := numberedParams(q)
	for i, a := range args {
		if _, named := a.(sql.NamedArg); !named && used != nil && !used[i+1] {
			b.WriteString("\x00-") // the text does not read this value (a time that the call binds but the query ignores)
			continue
		}
		fmt.Fprintf(&b, "\x00%T:%v", a, a)
	}
	return b.String()
}

// changedHostsParam is the number of the parameter that a part query may use for the JSON list of the changed hosts.
const changedHostsParam = 40

// queryAllMemoHost is queryAllMemo for a read whose rows each belong to one host (hostOf) and do not depend on the
// rows of other hosts (see memoHostRows). part gives, for some hosts, the text and the arguments of the same read
// restricted to these hosts (it can use the JSON list of the hosts at ?40, changedHostsParam, or cut the lists
// in args to these hosts so that the hosts drive the read). The rows come back in the order of the host names.
// The result is shared: callers only read it.
func queryAllMemoHost[T any](ctx context.Context, s *Store, q, hostTable string, hostOf func(*T) string, scan func(*sql.Rows, *T) error,
	part func(hosts []string) (string, []any), args ...any) ([]T, error) {
	return memoHostRows(ctx, s, memoKeyOf(q, args), hostTable, []string{q}, hostOf,
		func() ([]T, error) { return queryAll(ctx, s.q(), q, scan, args...) },
		func(hosts []string) ([]T, error) {
			pq, pa := part(hosts)
			return queryAll(ctx, s.q(), pq, scan, pa...)
		})
}

// hostSetOf is a set of the hosts.
func hostSetOf(hosts []string) map[string]bool {
	m := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		m[h] = true
	}
	return m
}

// numberedParams lists the numbers N of the parameters ?N that the query text reads; nil when the text has a
// parameter without a number (then every value counts).
func numberedParams(q string) map[int]bool {
	used := map[int]bool{}
	for i := 0; i < len(q); i++ {
		if q[i] != '?' {
			continue
		}
		j := i + 1
		for j < len(q) && q[j] >= '0' && q[j] <= '9' {
			j++
		}
		if j == i+1 {
			return nil
		}
		n, _ := strconv.Atoi(q[i+1 : j])
		used[n] = true
	}
	return used
}

// hostRows is the kept result of memoHostRows: the rows of each host, the rows of all hosts in the order of
// the host names, and the write counter of each host of the host table at the time of the read.
type hostRows[T any] struct {
	by   map[string][]T
	flat []T
	hv   map[string]int64
}

// memoHostPatched counts the reads that were patched by host (the tests look at it).
var memoHostPatched atomic.Int64

// hostPatchShare: when more than one in this many hosts changed, the read runs again for all hosts.
const hostPatchShare = 4

// hostPatchSlack is the number of changed hosts that a patch always takes.
const hostPatchSlack = 64

func newHostRows[T any](by map[string][]T, hv map[string]int64) *hostRows[T] {
	hosts := make([]string, 0, len(by))
	n := 0
	for h, rs := range by {
		hosts = append(hosts, h)
		n += len(rs)
	}
	slices.Sort(hosts)
	flat := make([]T, 0, n)
	for _, h := range hosts {
		flat = append(flat, by[h]...)
	}
	return &hostRows[T]{by: by, flat: flat, hv: hv}
}

// memoHostRows is memoTables for a read whose rows each belong to one host (hostOf) and do not depend on the
// rows of other hosts: the result of a host table (hostTable) is kept by host. After a commit that wrote some
// hosts of hostTable and none of the other tables of sqls, only these hosts are read again (part, which runs
// the read of full for the given hosts only) and the other hosts keep their rows. The rows come back in the
// order of the host names, a row of one host in the order of the read. The result is shared: callers only read it.
func memoHostRows[T any](ctx context.Context, s *Store, key, hostTable string, sqls []string, hostOf func(*T) string,
	full func() ([]T, error), part func(hosts []string) ([]T, error)) ([]T, error) {
	plain := func() ([]T, error) { return full() }
	if s.txq != nil || !useDVMemo {
		return plain()
	}
	h := s.rowColsHolder()
	_, dv, ok := h.state(ctx, s.path)
	if !ok {
		return plain()
	}
	e, found := h.getDV(key)
	cur, _ := e.val.(*hostRows[T])
	if found && e.dv == dv && cur != nil {
		return cur.flat, nil
	}
	sc, sn := h.mvState(ctx, dv)
	var deps *mvDeps
	if sc != nil {
		deps = sc.mergedDeps(sqls)
	}
	if deps == nil || !deps.ok || !slices.Contains(deps.hostT, hostTable) {
		return memoAtVersion(ctx, s, key, plain)
	}
	fp := sn.fp(deps, hostTable)
	hv := sn.hosts[hostTable]
	save := func(r *hostRows[T]) {
		if _, dv2, ok2 := h.state(ctx, s.path); ok2 && dv2 == dv { // else a commit came in while reading: either state
			h.storeDV(key, dvEntry{dv: dv, val: r, fp: fp, deps: deps})
		}
	}
	group := func(rs []T, into map[string][]T) {
		for i := range rs {
			k := hostOf(&rs[i])
			into[k] = append(into[k], rs[i])
		}
	}
	if found && cur != nil && e.deps != nil && e.fp == fp {
		var changed []string
		for host, v := range hv {
			if cur.hv[host] != v {
				changed = append(changed, host)
			}
		}
		for host := range cur.hv {
			if _, still := hv[host]; !still {
				changed = append(changed, host)
			}
		}
		if len(changed) == 0 { // the commit wrote none of the hosts
			h.mu.Lock()
			if c, ok := h.dvm[key]; ok && c.dv == e.dv {
				c.dv = dv
				h.dvm[key] = c
			}
			h.mu.Unlock()
			return cur.flat, nil
		}
		if len(changed) <= hostPatchSlack+len(hv)/hostPatchShare {
			slices.Sort(changed)
			rs, err := part(changed)
			if err != nil {
				return nil, err
			}
			memoHostPatched.Add(1)
			by := make(map[string][]T, len(cur.by)+1)
			for k, v := range cur.by {
				by[k] = v
			}
			for _, c := range changed {
				delete(by, c)
			}
			group(rs, by)
			r := newHostRows(by, hv)
			save(r)
			return r.flat, nil
		}
	}
	rs, err := full()
	if err != nil {
		return nil, err
	}
	by := map[string][]T{}
	group(rs, by)
	r := newHostRows(by, hv)
	save(r)
	return r.flat, nil
}
