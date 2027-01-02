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
	t.Parallel()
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
	t.Parallel()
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

// A file that the agent classified stays in the data with its class, is not counted as unknown (host count, fleet list,
// host files list), and shows in its own list and in the host Software tab under its own origin.
func TestUnmanagedClassifiedNotUnknown(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	files := func(classes map[string]string, items ...string) *inventory.Result[string] {
		return &inventory.Result[string]{Items: items, Classes: classes}
	}
	cls := map[string]string{"/usr/local/bin/mine": inventory.PathOwnScript, "/opt/stack": inventory.PathComposeStack}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "a1", ZabbixID: "a1", Files: files(cls, "/usr/local/bin/mine", "/opt/stack", "/opt/unknown"), Procs: files(nil, "/usr/local/bin/mine"), Lang: &inventory.LangScan{}},
		{Name: "a2", ZabbixID: "a2", Files: files(nil, "/usr/local/bin/mine"), Lang: &inventory.LangScan{}}, // the same path, not classified here
	}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, it := range pg.Items {
		got[it.Kind+" "+it.Path] = it.NHosts
	}
	// unknown: the file of a2 (one host), /opt/unknown, and the process
	if len(got) != 3 || got["file /usr/local/bin/mine"] != 1 || got["file /opt/unknown"] != 1 || got["process /usr/local/bin/mine"] != 1 {
		t.Fatalf("unknown software %v", got)
	}
	if pg.Files != 2 || pg.Procs != 1 {
		t.Errorf("counts files %d procs %d", pg.Files, pg.Procs)
	}
	if pg.ClassifiedTotal != 2 || len(pg.Classified) != 2 {
		t.Fatalf("classified %+v", pg.Classified)
	}
	// sorted by class, then path; the host list holds only the hosts that classified the path
	c0, c1 := pg.Classified[0], pg.Classified[1]
	if c0.Class != inventory.PathComposeStack || c0.Path != "/opt/stack" || c1.Class != inventory.PathOwnScript || c1.NHosts != 1 || len(c1.Hosts) != 1 || c1.Hosts[0] != "a1" {
		t.Errorf("classified rows %+v %+v", c0, c1)
	}
	if only, _ := s.UnmanagedFleetScoped(ctx, AllScope, UnmanagedProcess, "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed); len(only.Classified) != 0 {
		t.Error("the list of programs shows classified files")
	}
	if q, _ := s.UnmanagedFleetScoped(ctx, AllScope, "", "stack", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed); len(q.Classified) != 1 || q.Total != 0 {
		t.Errorf("text filter: %+v", q)
	}
	// the host: the unknown count and the files list leave the classified rows out
	d, ok, err := s.GetHostScoped(ctx, AllScope, "a1")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if fmt.Sprint(d.UnmanagedFileList) != "[/opt/unknown]" {
		t.Errorf("host files list %v", d.UnmanagedFileList)
	}
	hosts, err := s.ListHostsScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if h.Name == "a1" && h.UnmanagedFiles != 1 {
			t.Errorf("a1 counts %d unknown files, want 1", h.UnmanagedFiles)
		}
		if h.Name == "a2" && h.UnmanagedFiles != 1 {
			t.Errorf("a2 counts %d unknown files, want 1", h.UnmanagedFiles)
		}
	}
	// the Software tab: the classified rows have their own origin and text, and are not in "unmanaged"
	counts, err := s.HostSoftwareCountsScoped(ctx, AllScope, "a1", nil)
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, c := range counts {
		n[c.Origin] = c.N
	}
	if n[OriginUnmanaged] != 2 || n[OriginClassified] != 2 { // /opt/unknown and the process; the two classified files
		t.Errorf("origin counts %v", n)
	}
	pgs, err := s.HostSoftwarePageScoped(ctx, AllScope, "a1", HostSoftwareFilter{Origin: OriginClassified, Sort: SoftSortName}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(pgs.Rows) != 2 || !strings.Contains(pgs.Rows[0].Origin+pgs.Rows[1].Origin, "Own script") || !strings.Contains(pgs.Rows[0].Origin+pgs.Rows[1].Origin, "Compose project") {
		t.Errorf("classified rows %+v", pgs.Rows)
	}
}

// A host with one of its two lists is counted as missing the other one.
func TestUnmanagedFleetMissingLists(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	h := modSnap("a1", "", nil, []string{"/opt/x"}, nil)
	h.Procs = nil
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{h}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.UnmanagedFleetScoped(ctx, AllScope, "", "", "", false, 10, 0, 5)
	if err != nil || pg.NoFiles != 0 || pg.NoProcs != 1 || len(pg.Items) != 1 {
		t.Errorf("%+v %v", pg, err)
	}
}

// The check overview never says ok for a check without a run.
func TestCheckOverviewNotRun(t *testing.T) {
	t.Parallel()
	s := open(t)
	failing, notRun, _, err := s.CheckOverview(context.Background())
	if err != nil || failing != 0 || notRun == 0 {
		t.Errorf("%d %d %v", failing, notRun, err)
	}
}
