package store

import (
	"context"
	"database/sql"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
)

// The software page keeps a fixed set of statements for all hosts, scopes, filters, sorts, pages and search
// words, and gives the same result as a query that is compiled on every call, also with many callers on a
// read pool.
func TestHostSoftwareKeptStatements(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	r, err := OpenReadPool(s, 3)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	r.SetClock(s.now)
	plain := *s
	plain.stmts = nil // compiles on every call

	type call struct {
		sc            Scope
		host, query   string
		offset, limit int
	}
	var calls []call
	for _, sc := range []Scope{AllScope, TenantScope("a", "b")} {
		for _, host := range []string{"h00", "h03", "h04"} {
			for _, q := range []string{"ssl", "linux", "no such item"} {
				for _, pg := range [][2]int{{0, 3}, {2, 50}, {1000, 3}} {
					calls = append(calls, call{sc, host, q, pg[0], pg[1]})
				}
			}
		}
	}
	page := func(st *Store, c call) string {
		pg, err := st.HostSoftwarePageScoped(ctx, c.sc, c.host, HostSoftwareFilter{Query: c.query, Sort: SoftSortName, Desc: c.offset > 0}, c.offset, c.limit)
		return fmt.Sprintf("%+v %v", pg, err)
	}
	want := make([]string, len(calls))
	for i, c := range calls {
		want[i] = page(&plain, c)
	}
	for name, st := range map[string]*Store{"writer": s, "read pool": r} {
		var wg sync.WaitGroup
		for w := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := w; i < len(calls); i += 2 { // two callers for each call
					if got := page(st, calls[i]); got != want[i] {
						t.Errorf("%s %+v:\n got %s\nwant %s", name, calls[i], got, want[i])
						return
					}
				}
			}()
		}
		wg.Wait()
		if n := len(st.stmts.m); n != 4 {
			t.Errorf("%s: %d statements kept, want the two pages, the count and the reviews", name, n)
		}
	}

	// the chips and the tab badge keep their statements too, with the same numbers
	for _, host := range []string{"h00", "h03"} {
		wantChips, err := plain.HostSoftwareCountsScoped(ctx, AllScope, host, nil)
		if err != nil {
			t.Fatal(err)
		}
		wantTabs, err := plain.HostTabsScoped(ctx, AllScope, host)
		if err != nil {
			t.Fatal(err)
		}
		chips, err := s.HostSoftwareCountsScoped(ctx, AllScope, host, nil)
		if err != nil || !reflect.DeepEqual(chips, wantChips) {
			t.Errorf("chips %s: %v %v, want %v", host, chips, err, wantChips)
		}
		tabs, err := s.HostTabsScoped(ctx, AllScope, host)
		if err != nil || tabs != wantTabs {
			t.Errorf("tabs %s: %+v %v, want %+v", host, tabs, err, wantTabs)
		}
	}
	if n := len(s.stmts.m); n != 6 {
		t.Errorf("%d statements kept, want 6", n)
	}
}

// The one statement orders and filters by its parameters like a query with the ORDER BY and WHERE written out.
func TestHostSoftwareBoundSortAndFilter(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	keys := map[string]string{
		SoftSortName: `name COLLATE NOCASE`, SoftSortVersion: `version COLLATE debver`, SoftSortOrigin: `origin`, SoftSortUpdate: `upd COLLATE debver`,
		SoftSortCVEs: `CASE WHEN scanned THEN n ELSE -1 END`, SoftSortPath: `path`, SoftSortChanged: `chg`, "": "", "no-such-key": "",
	}
	origins := map[string]string{
		OriginAll: `1`, OriginUpgradable: `kind IN ('dist','outside') AND upd<>''`, OriginOutside: `kind='outside'`, OriginUnmanaged: `kind IN ('file','proc','kmod')`,
		OriginLanguage: `kind IN ('pypi','npm','composer','gem','cpan')`, OriginPHP: `kind IN ('php','plugin')`, OriginSandboxed: `kind='sandbox'`, OriginClassified: `kind='known'`,
	}
	// rows that the sort keys and the origins tell apart
	for _, q := range []string{
		`INSERT INTO out_of_distro(host,name,version,origin) VALUES ('h00','bash','5','zz'), ('h00','tool','1.9','aa'), ('h00','Tool2','1.10','mm')`,
		`INSERT INTO upgradable(host,name,current_ver,candidate,origin_suite) VALUES ('h00','openssl','3','3.10','x'), ('h00','legacy','1','1.9','x')`,
		`UPDATE hosts SET origin_state='ok', sandboxed_state='ok' WHERE name='h00'`,
		`INSERT INTO sandboxed_apps(host,kind,name,version,origin,path) VALUES ('h00','snap','a-snap','2','','/snap/a')`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	names := func(query string, args ...any) []string {
		got, err := queryAll(ctx, s.db, query, func(r *sql.Rows, v *string) error { return r.Scan(v) }, args...)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	base, err := s.hostSoftArgs(ctx, AllScope, "h00", nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, col := range keys {
		for _, desc := range []bool{false, true} {
			for origin, cond := range origins {
				dir := ` ASC`
				if desc {
					dir = ` DESC`
				}
				order := col + dir
				if col == "" {
					order = `CASE WHEN scanned THEN n ELSE -1 END DESC`
				}
				want := names(hostSoftCTE+` SELECT name||' '||arch FROM s WHERE `+cond+` ORDER BY `+order+`, worst, name COLLATE NOCASE, version, arch, path`, base...)
				pg, err := s.HostSoftwarePageScoped(ctx, AllScope, "h00", HostSoftwareFilter{Sort: key, Desc: desc, Origin: origin}, 0, 1000)
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, r := range pg.Rows {
					got = append(got, r.Name+" "+r.Arch)
				}
				if !slices.Equal(got, want) || pg.Total != len(want) {
					t.Errorf("sort %q desc %v origin %q: total %d\n got %v\nwant %v", key, desc, origin, pg.Total, got, want)
				}
			}
		}
	}
}
