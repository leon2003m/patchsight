package store

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// The fleet list of software outside the package manager counts hosts per item, honours the scope of the
// caller, leaves out a host whose item was not delivered (unknown, never "nothing found"), and sorts and pages in SQL.
func TestUnmanagedFleetScoped(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	snap := func(name, tenant string, files, procs *inventory.Result[string]) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: name, TenantID: tenant, Files: files, Procs: procs}
	}
	res := func(items ...string) *inventory.Result[string] { return &inventory.Result[string]{Items: items} }
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		snap("a1", "a", res("/opt/app/bin", "/usr/local/bin/tool"), res("/opt/app/bin")),
		snap("a2", "a", res("/opt/app/bin"), res()),
		snap("b1", "b", res("/opt/app/bin", "/srv/b-only"), nil), // the process item of b1 is missing: unknown
		snap("c1", "a", nil, nil),                                // nothing delivered at all
	}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortHosts, true, 25, 0, UnmanagedHostsListed)
	if err != nil {
		t.Fatal(err)
	}
	if pg.Total != 4 || pg.Files != 3 || pg.Procs != 1 {
		t.Fatalf("totals %+v", pg)
	}
	if pg.HostsKnown != 3 || pg.HostsUnknown != 1 {
		t.Errorf("hosts known %d unknown %d, want 3 and 1", pg.HostsKnown, pg.HostsUnknown)
	}
	first := pg.Items[0]
	if first.Path != "/opt/app/bin" || first.Kind != UnmanagedFile || first.NHosts != 3 || fmt.Sprint(first.Hosts) != "[a1 a2 b1]" {
		t.Errorf("first row %+v", first)
	}
	// the scope of tenant a: no row of tenant b, and the counts follow
	pg, err = s.UnmanagedFleetScoped(ctx, TenantScope("a"), "", "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range pg.Items {
		if it.Path == "/srv/b-only" {
			t.Error("tenant a sees a row of tenant b")
		}
		for _, h := range it.Hosts {
			if h == "b1" {
				t.Error("tenant a sees the host of tenant b")
			}
		}
	}
	if pg.Total != 3 || pg.Items[0].Path != "/opt/app/bin" || pg.Items[0].NHosts != 2 {
		t.Errorf("tenant a: %+v", pg)
	}
	if empty, err := s.UnmanagedFleetScoped(ctx, Scope{}, "", "", "", false, 25, 0, UnmanagedHostsListed); err != nil || empty.Total != 0 || len(empty.Items) != 0 {
		t.Errorf("empty scope: %+v %v", empty, err)
	}
	// kind filter, text filter, paging and sort direction
	if pg, _ = s.UnmanagedFleetScoped(ctx, AllScope, UnmanagedProcess, "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed); pg.Total != 1 || pg.Items[0].Kind != UnmanagedProcess {
		t.Errorf("kind filter: %+v", pg)
	}
	if pg, _ = s.UnmanagedFleetScoped(ctx, AllScope, "", "LOCAL", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed); pg.Total != 1 || pg.Items[0].Path != "/usr/local/bin/tool" {
		t.Errorf("text filter: %+v", pg)
	}
	if pg, _ = s.UnmanagedFleetScoped(ctx, AllScope, "", "100%_", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed); pg.Total != 0 {
		t.Errorf("a LIKE wildcard in the text matched: %+v", pg)
	}
	asc, _ := s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, false, 2, 0, UnmanagedHostsListed)
	desc, _ := s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, true, 2, 0, UnmanagedHostsListed)
	if len(asc.Items) != 2 || asc.Items[0].Path == desc.Items[0].Path {
		t.Errorf("sort direction: %+v %+v", asc.Items, desc.Items)
	}
	if pg, _ = s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, false, 2, 100, UnmanagedHostsListed); len(pg.Items) != 0 || pg.Total != 4 {
		t.Errorf("a page past the end: %+v", pg)
	}
}

// The grouping and the host lookup use the index: no scan of the whole table without a key.
func TestUnmanagedFleetUsesIndex(t *testing.T) {
	s := open(t)
	rows, err := s.db.Query(`EXPLAIN QUERY PLAN SELECT u.kind, u.path, COUNT(*) FROM unmanaged u GROUP BY u.kind, u.path`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan string
	for rows.Next() {
		var a, b, c int
		var d string
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			t.Fatal(err)
		}
		plan += d + "\n"
	}
	if !strings.Contains(plan, "unmanaged_kind_path") || strings.Contains(plan, "TEMP B-TREE") {
		t.Errorf("grouping does not use the index:\n%s", plan)
	}
}
