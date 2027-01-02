package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"sync"
)

// Write counters for the kept reads (migration 0142, docs/SCALE.md section 22).
//
// PRAGMA data_version changes with every commit, also with a commit of a host scan that does not write
// the tables a read looks at. The table memo_ver has a counter for each tracked table (kind 't') and for
// each host of the tracked host tables (kind = table name, key = host). Triggers count every write.
// A kept read names the tables it reads (found in its SQL text, see memoDepsOf); it stays valid while the
// counters of these tables are the same, also after a commit. A read that names a table without a trigger
// is kept by data_version only, as before.

// mvSnap is memo_ver at one data version. It is never changed after it is made.
type mvSnap struct {
	dv    int64
	t     map[string]int64            // table counters
	hosts map[string]map[string]int64 // host table -> host -> counter
	sum   map[string]int64            // host table -> sum of its host counters (rises with every write)
}

// mvSchema is what the database says about tables, views and triggers (read once for a database file).
type mvSchema struct {
	names   map[string]bool   // tables and views (lower case)
	views   map[string]string // view -> its SQL text
	table   map[string]bool   // tracked by a table counter
	hostTbl map[string]bool   // tracked by a counter for each host
	deps    sync.Map          // SQL text -> *mvDeps
}

// mvDeps are the tracked tables a SQL text reads. ok is false when it reads a table that is not tracked.
type mvDeps struct {
	tables []string // tracked by a table counter
	hostT  []string // tracked by host
	ok     bool
	bad    []string // the tables without a counter
}

// narrowTracked: tables whose counter holds only some columns. A mention of the table counts as tracked
// only inside the exact text on the right; any other mention makes the read untracked.
var narrowTracked = map[string]string{"hosts": "SELECT name FROM hosts WHERE tenant_id IN"}

// aliasTracked: a table that holds nothing of its own. A word on the left counts as the table on the right.
var aliasTracked = map[string]string{"vuln_search": "vuln_search_terms"}

func loadMvSchema(ctx context.Context, db *sql.DB) (*mvSchema, error) {
	sc := &mvSchema{names: map[string]bool{}, views: map[string]string{}, table: map[string]bool{}, hostTbl: map[string]bool{}}
	rows, err := db.QueryContext(ctx, `SELECT type,name,tbl_name,COALESCE(sql,'') FROM sqlite_master WHERE type IN ('table','view','trigger')`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var typ, name, tbl, def string
		if err := rows.Scan(&typ, &name, &tbl, &def); err != nil {
			return nil, err
		}
		switch typ {
		case "table":
			sc.names[strings.ToLower(name)] = true
		case "view":
			sc.names[strings.ToLower(name)] = true
			sc.views[strings.ToLower(name)] = def
		case "trigger":
			if strings.HasPrefix(name, "mvt_") {
				sc.table[strings.ToLower(tbl)] = true
			} else if strings.HasPrefix(name, "mvh_") {
				sc.hostTbl[strings.ToLower(tbl)] = true
			}
		}
	}
	return sc, rows.Err()
}

// depsOf lists the tables that the SQL text names (views are opened). The scan is by words, so a word that
// is the name of a table (a column of the same name) counts too: that can only make a read untracked.
func (sc *mvSchema) depsOf(q string) *mvDeps {
	if v, ok := sc.deps.Load(q); ok {
		if d, ok := v.(*mvDeps); ok {
			return d
		}
		// not an *mvDeps (cannot happen: only this function stores here): scan again below
	}
	d := &mvDeps{ok: true}
	seen := map[string]bool{}
	var walk func(text string)
	walk = func(text string) {
		for t, pat := range narrowTracked {
			if strings.Contains(text, pat) {
				text = strings.ReplaceAll(text, pat, " "+t+"_scope ")
				if !seen[t] && sc.table[t] {
					seen[t] = true
					d.tables = append(d.tables, t)
				}
			}
		}
		for _, w := range sqlWords(text) {
			if a, ok := aliasTracked[w]; ok && sc.names[w] {
				w = a
			}
			if !sc.names[w] || seen[w] {
				continue
			}
			seen[w] = true
			switch {
			case sc.table[w] && narrowTracked[w] == "":
				d.tables = append(d.tables, w)
			case sc.hostTbl[w]:
				d.hostT = append(d.hostT, w)
			case sc.views[w] != "":
				walk(sc.views[w])
			default:
				d.ok = false
				d.bad = append(d.bad, w)
			}
		}
	}
	walk(q)
	slices.Sort(d.tables)
	slices.Sort(d.hostT)
	sc.deps.Store(q, d)
	return d
}

// sqlWords splits a SQL text into lower case identifier words.
func sqlWords(q string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(q); i++ {
		var c byte
		if i < len(q) {
			c = q[i]
		}
		if c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' && start >= 0 {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			out = append(out, strings.ToLower(q[start:i]))
			start = -1
		}
	}
	return out
}

// mvState returns the tracked schema (nil when it cannot be read) and the counters at data version dv.
func (h *rowColsHolder) mvState(ctx context.Context, dv int64) (*mvSchema, *mvSnap) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dvdb == nil {
		return nil, nil
	}
	if h.mvs == nil {
		sc, err := loadMvSchema(ctx, h.dvdb)
		if err != nil {
			return nil, nil
		}
		h.mvs = sc
	}
	if len(h.mvs.table)+len(h.mvs.hostTbl) == 0 {
		return nil, nil
	}
	if h.snap != nil && h.snap.dv == dv {
		return h.mvs, h.snap
	}
	sn := &mvSnap{dv: dv, t: map[string]int64{}, hosts: map[string]map[string]int64{}, sum: map[string]int64{}}
	rows, err := h.dvdb.QueryContext(ctx, `SELECT kind,key,ver FROM memo_ver`)
	if err != nil {
		return nil, nil
	}
	defer rows.Close()
	for rows.Next() {
		var k, key string
		var v int64
		if err := rows.Scan(&k, &key, &v); err != nil {
			return nil, nil
		}
		if k == "t" {
			sn.t[key] = v
			continue
		}
		m := sn.hosts[k]
		if m == nil {
			m = map[string]int64{}
			sn.hosts[k] = m
		}
		m[key] = v
		sn.sum[k] += v
	}
	if rows.Err() != nil {
		return nil, nil
	}
	h.snap = sn
	return h.mvs, sn
}

// fp is the sum of the counters of the tables of d (the host tables as a whole, except skip). A counter
// only rises, so any write to one of the tables raises the sum.
func (sn *mvSnap) fp(d *mvDeps, skip string) int64 {
	var s int64
	for _, t := range d.tables {
		s += sn.t[t]
	}
	for _, t := range d.hostT {
		if t != skip {
			s += sn.sum[t]
		}
	}
	return s
}

// mergedDeps is the tracked tables of all the texts; nil when there is no text.
func (sc *mvSchema) mergedDeps(sqls []string) *mvDeps {
	if len(sqls) == 1 {
		return sc.depsOf(sqls[0])
	}
	m := &mvDeps{ok: true}
	for _, q := range sqls {
		d := sc.depsOf(q)
		if !d.ok {
			return d
		}
		m.tables = append(m.tables, d.tables...)
		m.hostT = append(m.hostT, d.hostT...)
	}
	slices.Sort(m.tables)
	m.tables = slices.Compact(m.tables)
	slices.Sort(m.hostT)
	m.hostT = slices.Compact(m.hostT)
	return m
}
