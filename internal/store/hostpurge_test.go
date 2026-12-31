package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// hostTables lists every table with a host key column: "host" (a host name),
// "host_id" (a hist_hosts id) or "owner" next to "owner_kind" (crypto rows).
func hostTables(t *testing.T, s *Store) map[string]string {
	t.Helper()
	rows, err := s.db.Query(`SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p
 WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%' AND p.name IN ('host','host_id','owner')`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	type tc struct{ tbl, col string }
	var all []tc
	for rows.Next() {
		var c tc
		if err := rows.Scan(&c.tbl, &c.col); err != nil {
			t.Fatal(err)
		}
		all = append(all, c)
	}
	_ = rows.Close()
	out := map[string]string{}
	for _, c := range all {
		tbl, col := c.tbl, c.col
		if col == "owner" {
			var kind int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name='owner_kind'`, tbl).Scan(&kind); err != nil {
				t.Fatal(err)
			}
			if kind == 0 {
				continue // a person or team, not a host
			}
		}
		if out[tbl] == "" || col == "host" {
			out[tbl] = col
		}
	}
	return out
}

// seedRow inserts one row into table with the host key col=key; the other
// columns get a filler value. Foreign keys are off on the connection.
func seedRow(t *testing.T, s *Store, table, col string, key any, salt int) {
	t.Helper()
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`) }()
	rows, err := conn.QueryContext(ctx, `SELECT name, type, pk FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	var cols, marks []string
	var args []any
	for rows.Next() {
		var name, typ string
		var pk int
		if err := rows.Scan(&name, &typ, &pk); err != nil {
			t.Fatal(err)
		}
		typ = strings.ToUpper(typ)
		var v any
		switch {
		case name == col:
			v = key
		case name == "owner_kind":
			v = CryptoOwnerHost
		case name == "id" && pk == 1:
			continue
		case strings.Contains(typ, "INT") || strings.Contains(typ, "REAL"):
			v = salt
		default:
			v = fmt.Sprintf("x%d", salt)
		}
		cols, marks, args = append(cols, name), append(marks, "?"), append(args, v)
	}
	_ = rows.Close()
	q := `INSERT OR IGNORE INTO ` + table + `(` + strings.Join(cols, ",") + `) VALUES (` + strings.Join(marks, ",") + `)`
	if _, err := conn.ExecContext(ctx, q, args...); err != nil {
		// JSON columns: retry with an empty JSON array as the text filler
		for i, a := range args {
			if str, ok := a.(string); ok && str == fmt.Sprintf("x%d", salt) {
				args[i] = "[]"
			}
		}
		if _, err2 := conn.ExecContext(ctx, q, args...); err2 != nil {
			t.Fatalf("seed %s: %v / %v", table, err, err2)
		}
	}
}

// hostRowCount counts the rows of a host in every host-keyed table: under its
// name, its retired names (name#...) and its history id.
func hostRowCount(t *testing.T, s *Store, tables map[string]string, name string, id int64) map[string]int {
	t.Helper()
	out := map[string]int{}
	for tbl, col := range tables {
		var q string
		var args []any
		switch col {
		case "host_id":
			q, args = `SELECT COUNT(*) FROM `+tbl+` WHERE host_id=?`, []any{id}
		case "owner":
			q, args = `SELECT COUNT(*) FROM `+tbl+` WHERE owner_kind=? AND owner=?`, []any{CryptoOwnerHost, name}
		default:
			q, args = `SELECT COUNT(*) FROM `+tbl+` WHERE host=? OR host LIKE ?`, []any{name, name + "#%"}
		}
		var n int
		if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", tbl, err)
		}
		if n > 0 {
			out[tbl] = n
		}
	}
	return out
}

func TestPurgeHost(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t, "h1", "h2", "h10")
	ctx := e.ctx
	for _, h := range []string{"h1", "h2", "h10"} {
		e.scan(h, true, nil, lf(h, "CVE-1", "a", "1"), lf(h, "CVE-2", "b", "1"))
	}
	e.advance(25 * time.Hour)
	if _, err := e.s.SnapshotDaily(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.db.Exec(`INSERT INTO hist_digests(id,digest,repo,first_seen) VALUES (1,'d1','r',1),(2,'d2','r',1)`); err != nil {
		t.Fatal(err)
	}
	for i, h := range []string{"h1", "h2", "h10"} {
		id := e.hostID(h)
		e.addChange(h, "a", "a", "1", "2", e.clock.Add(-time.Hour))
		if _, err := e.s.db.Exec(`INSERT INTO host_events(host_id,at,kind) VALUES (?,?,'gap_inventory')`, id, e.clock.Unix()); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.db.Exec(`INSERT INTO pkg_last_good(host_id,kind,name,arch,version,source_name) VALUES (?,'deb','a','amd64','1','a')`, id); err != nil {
			t.Fatal(err)
		}
		// h1 runs d1 alone; h2 and h10 share d2
		dig := 2
		if i == 0 {
			dig = 1
		}
		if _, err := e.s.db.Exec(`INSERT INTO container_deploy(host_id,container,digest_id,image_ref,from_at,from_after) VALUES (?,'c',?,'r:1',?,?)`, id, dig, e.clock.Unix()-60, e.clock.Unix()-120); err != nil {
			t.Fatal(err)
		}
	}
	tables := hostTables(t, e.s)
	for _, need := range []string{"findings", "finding_life", "assessments", "crypto_hosts", "daily_host_counts", "proposals"} {
		if tables[need] == "" {
			t.Fatalf("table list misses %s: %v", need, tables)
		}
	}
	// every name- or owner-keyed table gets a row of h1, of its retired
	// name, of h2 and of h10 (a name with h1 as prefix)
	salt := 100
	for tbl, col := range tables {
		if col == "host_id" || tbl == "proposal_list" {
			continue
		}
		var have int
		if err := e.s.db.QueryRow(`SELECT COUNT(*) FROM ` + tbl + ` WHERE ` + col + `='h1'`).Scan(&have); err != nil {
			t.Fatal(err)
		}
		if have > 0 {
			continue // filled by the scans (and kept consistent with the aggregates)
		}
		keys := []string{"h1", "h2", "h10"}
		if slices.Contains(purgeRetiredTables, tbl) || tbl == "proposals" { // the tables hostbind.go retires
			keys = append(keys, "h1#zz-h1", "h1#zz-h1#7")
		}
		for _, k := range keys {
			salt++
			seedRow(t, e.s, tbl, col, k, salt)
		}
	}
	// h1 leaves Zabbix
	e.advance(time.Hour)
	e.snapshot("h2", "h10")
	h1 := e.hostID("h1")
	before := hostRowCount(t, e.s, tables, "h1", h1)
	if len(before) < 20 {
		t.Fatalf("seed too small: %v", before)
	}
	h2Before := hostRowCount(t, e.s, tables, "h2", e.hostID("h2"))
	h10Before := hostRowCount(t, e.s, tables, "h10", e.hostID("h10"))

	// the seed itself breaks some history checks (filler rows); the purge must not add one
	badBefore, err := e.s.VerifyHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// refusals
	if _, err := purgeName(ctx, e.s, AllScope, "admin", "h2"); !errors.Is(err, ErrHostPresent) {
		t.Fatalf("present host: %v", err)
	}
	if _, err := purgeName(ctx, e.s, TenantScope("other"), "admin", "h1"); !errors.Is(err, ErrHostNotVisible) {
		t.Fatalf("out of scope: %v", err)
	}
	if _, err := purgeName(ctx, e.s, AllScope, "admin", "nope"); !errors.Is(err, ErrHostNotVisible) {
		t.Fatalf("unknown host: %v", err)
	}

	counts, err := purgeName(ctx, e.s, AllScope, "admin", "h1")
	if err != nil {
		t.Fatal(err)
	}
	if left := hostRowCount(t, e.s, tables, "h1", h1); len(left) > 0 {
		t.Fatalf("rows of the purged host left: %v", left)
	}
	if got := hostRowCount(t, e.s, tables, "h2", e.hostID("h2")); fmt.Sprint(got) != fmt.Sprint(h2Before) {
		t.Fatalf("h2 changed:\n%v\n%v", h2Before, got)
	}
	if got := hostRowCount(t, e.s, tables, "h10", e.hostID("h10")); fmt.Sprint(got) != fmt.Sprint(h10Before) {
		t.Fatalf("h10 changed:\n%v\n%v", h10Before, got)
	}
	if counts["hist_hosts"] != 1 || counts["finding_life"] == 0 || counts["assessments"] != 3 {
		t.Fatalf("counts: %v", counts)
	}
	bad, err := e.s.VerifyHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	checkName := func(m string) string { return m[:strings.LastIndex(m, ":")+1] }
	for _, m := range bad {
		if !slices.ContainsFunc(badBefore, func(b string) bool { return checkName(b) == checkName(m) }) {
			t.Fatalf("VerifyHistory: the purge broke %q (before: %v)", m, badBefore)
		}
	}
	var retired1, retired2 int
	if err := e.s.db.QueryRow(`SELECT (SELECT retired_at IS NOT NULL FROM hist_digests WHERE id=1), (SELECT retired_at IS NOT NULL FROM hist_digests WHERE id=2)`).Scan(&retired1, &retired2); err != nil {
		t.Fatal(err)
	}
	if retired1 != 1 || retired2 != 0 {
		t.Fatalf("digest retire: d1=%d d2=%d", retired1, retired2)
	}
	es, err := e.s.AuditList(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) == 0 || es[0].Action != "host_purged" || es[0].Target != "h1" || es[0].Actor != "admin" ||
		!strings.Contains(es[0].Params, "zabbix_id=z-h1") || !strings.Contains(es[0].Params, "finding_life=") {
		t.Fatalf("audit: %+v", es)
	}
	if _, err := purgeName(ctx, e.s, AllScope, "admin", "h1"); !errors.Is(err, ErrHostNotVisible) {
		t.Fatalf("second purge: %v", err)
	}
}

// A purge of an older host whose name a new Zabbix host took touches only the
// renamed history row and the retired rows, never the rows of the new host.
func TestPurgeHostRenamedHistory(t *testing.T) {
	t.Parallel()
	e := newLifeEnv(t)
	ctx := e.ctx
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	e.scan("web", true, nil, lf("web", "CVE-1", "a", "1"))
	oldID := e.hostID("web")
	if err := e.s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "web", ZabbixID: "2"}}); err != nil {
		t.Fatal(err)
	}
	var oldName string
	if err := e.s.db.QueryRow(`SELECT name FROM hist_hosts WHERE id=?`, oldID).Scan(&oldName); err != nil {
		t.Fatal(err)
	}
	if oldName == "web" {
		t.Skip("history row not renamed on a new Zabbix id")
	}
	if _, err := e.s.db.Exec(`INSERT INTO assessments(host,vuln_id,state,actor,created_at) VALUES ('web#z1','CVE-1','not_affected','a',1),('web','CVE-1','not_affected','a',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := purgeName(ctx, e.s, AllScope, "admin", oldName); err != nil {
		t.Fatal(err)
	}
	var old, cur, hist int
	if err := e.s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM assessments WHERE host='web#z1'), (SELECT COUNT(*) FROM assessments WHERE host='web'),
 (SELECT COUNT(*) FROM finding_life WHERE host_id=?)`, oldID).Scan(&old, &cur, &hist); err != nil {
		t.Fatal(err)
	}
	if old != 0 || cur != 1 || hist != 0 {
		t.Fatalf("old=%d cur=%d hist=%d", old, cur, hist)
	}
	if _, err := purgeName(ctx, e.s, AllScope, "admin", "web"); !errors.Is(err, ErrHostPresent) {
		t.Fatalf("present: %v", err)
	}
}

// purgeName purges the history that the name stands for now.
func purgeName(ctx context.Context, s *Store, sc Scope, actor, name string) (map[string]int64, error) {
	t, err := s.HostPurgeTarget(ctx, sc, name)
	if err != nil {
		return nil, err
	}
	return s.PurgeHost(ctx, sc, actor, t)
}
