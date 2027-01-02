package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// memoVerOf reads a counter of memo_ver (0 when the row does not exist).
func memoVerOf(t *testing.T, s *Store, kind, key string) int64 {
	t.Helper()
	var v int64
	err := s.db.QueryRow(`SELECT COALESCE((SELECT ver FROM memo_ver WHERE kind=? AND key=?),0)`, kind, key).Scan(&v)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestMemoVerTriggersCoverTables: every tracked table has the three triggers (insert, delete, update) and
// each write moves the right counter. A missing or wrong trigger keeps a stale result after a write, so this
// fails when an invalidation is removed.
func TestMemoVerTriggersCoverTables(t *testing.T) {
	t.Parallel()
	s := open(t)
	rows, err := s.db.Query(`SELECT name,tbl_name FROM sqlite_master WHERE type='trigger' AND (name LIKE 'mvt\_%' ESCAPE '\' OR name LIKE 'mvh\_%' ESCAPE '\')`)
	if err != nil {
		t.Fatal(err)
	}
	ops := map[string][]string{}
	for rows.Next() {
		var name, tbl string
		if err := rows.Scan(&name, &tbl); err != nil {
			t.Fatal(err)
		}
		ops[tbl] = append(ops[tbl], name[strings.LastIndex(name, "_")+1:])
		if want := name[:4] + tbl + "_" + name[strings.LastIndex(name, "_")+1:]; name != want {
			t.Errorf("trigger %s on %s: the name must be %s", name, tbl, want)
		}
	}
	_ = rows.Close()
	want := []string{"del", "ins", "upd"}
	tracked := []string{"finding_groups", "funnel_units", "finding_group_counts", "image_findings", "containers", "image_scans", "hosts", "kev", "epss", "host_ids", "digest_counts", "digest_act", "vuln_search_terms"}
	for _, tbl := range tracked {
		got := slices.Clone(ops[tbl])
		slices.Sort(got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("table %s: triggers %v, want %v", tbl, got, want)
		}
	}
	sc, err := loadMvSchema(context.Background(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	for _, tbl := range tracked {
		if !sc.table[tbl] && !sc.hostTbl[tbl] {
			t.Errorf("table %s is not read as tracked", tbl)
		}
	}
}

// TestMemoVerCountersMove: a write to a tracked table raises its counter (the host's counter for a host table).
func TestMemoVerCountersMove(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	moved := func(kind, key string, f func()) {
		t.Helper()
		before := memoVerOf(t, s, kind, key)
		f()
		if after := memoVerOf(t, s, kind, key); after <= before {
			t.Errorf("counter %s/%s did not rise (%d, %d)", kind, key, before, after)
		}
	}
	notMoved := func(kind, key string, f func()) {
		t.Helper()
		before := memoVerOf(t, s, kind, key)
		f()
		if after := memoVerOf(t, s, kind, key); after != before {
			t.Errorf("counter %s/%s moved (%d, %d)", kind, key, before, after)
		}
	}
	// a host table: the counter of the host, and only of the host
	var host string
	if err := s.db.QueryRow(`SELECT host FROM finding_groups LIMIT 1`).Scan(&host); err != nil {
		t.Fatal(err)
	}
	other := "no-such-host"
	moved("finding_groups", host, func() { exec(`UPDATE finding_groups SET title=title||'x' WHERE host=?`, host) })
	notMoved("finding_groups", other, func() { exec(`UPDATE finding_groups SET title=title||'x' WHERE host=?`, host) })
	exec(`CREATE TEMP TABLE keep AS SELECT * FROM finding_groups WHERE host=? LIMIT 1`, host)
	moved("finding_groups", host, func() {
		exec(`DELETE FROM finding_groups WHERE rowid IN (SELECT rowid FROM finding_groups WHERE host=? LIMIT 1)`, host)
	})
	var cols []string
	crow, err := s.db.Query(`SELECT name FROM pragma_table_info('finding_groups')`)
	if err != nil {
		t.Fatal(err)
	}
	for crow.Next() {
		var c string
		if err := crow.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	_ = crow.Close()
	cl := strings.Join(cols, ",")
	moved("finding_groups", host, func() { exec(`INSERT INTO finding_groups(` + cl + `) SELECT ` + cl + ` FROM keep`) })
	moved("funnel_units", host, func() { exec(`UPDATE funnel_units SET ncve=ncve+1 WHERE host=?`, host) })
	moved("finding_group_counts", host, func() { exec(`UPDATE finding_group_counts SET n=n+1 WHERE host=?`, host) })
	// a table counter
	moved("t", "image_findings", func() {
		exec(`UPDATE image_findings SET title=title||'x' WHERE rowid=(SELECT MIN(rowid) FROM image_findings)`)
	})
	moved("t", "containers", func() { exec(`UPDATE containers SET name=name||'x' WHERE rowid=(SELECT MIN(rowid) FROM containers)`) })
	moved("t", "image_scans", func() { exec(`UPDATE image_scans SET ok=ok WHERE rowid=(SELECT MIN(rowid) FROM image_scans)`) })
	moved("t", "kev", func() { exec(`INSERT INTO kev(cve,date_added,ransomware) VALUES('CVE-X-2','2026-01-01',0)`) })
	moved("t", "epss", func() { exec(`INSERT INTO epss(cve,score,percentile) VALUES('CVE-X-3',0.5,0.5)`) })
	// hosts: the tenant moves the counter, the columns that every scan writes do not
	moved("t", "hosts", func() { exec(`UPDATE hosts SET tenant_id='zz' WHERE name=?`, host) })
	notMoved("t", "hosts", func() { exec(`UPDATE hosts SET updated_at=updated_at||'' WHERE name=?`, host) })
}

// TestMemoDepsOf: the tables of a SQL text are found by its words, views are opened, a table without a
// counter makes the read untracked, and hosts counts only in the tenant scope text.
func TestMemoDepsOf(t *testing.T) {
	t.Parallel()
	s := open(t)
	sc, err := loadMvSchema(context.Background(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	d := sc.depsOf(`SELECT g.host FROM finding_groups g JOIN containers c ON c.host=g.host WHERE g.kev=1`)
	if !d.ok || !reflect.DeepEqual(d.tables, []string{"containers", "kev"}) || !reflect.DeepEqual(d.hostT, []string{"finding_groups"}) {
		t.Errorf("deps %+v", d)
	}
	if d := sc.depsOf(`SELECT 1 FROM finding_groups g WHERE ` + hostScopeSQL("g.host", "?3")); !d.ok || !reflect.DeepEqual(d.tables, []string{"hosts"}) {
		t.Errorf("scope deps %+v", d)
	}
	if d := sc.depsOf(`SELECT name FROM hosts WHERE lang_state='x'`); d.ok {
		t.Errorf("a read of other columns of hosts must not be tracked: %+v", d)
	}
	if d := sc.depsOf(`SELECT 1 FROM finding_groups g, assessments a`); d.ok || !reflect.DeepEqual(d.bad, []string{"assessments"}) {
		t.Errorf("a table without a counter must make the read untracked: %+v", d)
	}
}

// memoCount runs read through memoTables and counts how often the read itself ran.
func memoCount(t *testing.T, s *Store, key string, sqls []string, n *int) {
	t.Helper()
	if _, err := memoTables(context.Background(), s, key, sqls, func() (int, error) { *n++; return *n, nil }); err != nil {
		t.Fatal(err)
	}
}

// TestMemoTablesSurviveOtherCommits: a kept read of the image tables stays after a scan of a host (a commit
// that wrote other tables), and runs again after a write of a table it names, at once.
func TestMemoTablesSurviveOtherCommits(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	ctx := context.Background()
	img := []string{`SELECT c.host FROM containers c JOIN image_scans s ON s.digest=c.image_digest`}
	var n int
	memoCount(t, s, "t1", img, &n)
	memoCount(t, s, "t1", img, &n)
	if n != 1 {
		t.Fatalf("a repeated read ran %d times", n)
	}
	// a scan of a host writes the host tables and not the image tables
	if err := s.SaveScan(ctx, "h01", "x", "db", []Finding{{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-0001", Severity: "HIGH", FixedVersion: "6", Status: "affected", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
	memoCount(t, s, "t1", img, &n)
	if n != 1 {
		t.Fatalf("the read ran again after a scan of a host: %d", n)
	}
	// a write of a table that the read names
	if _, err := s.db.Exec(`UPDATE containers SET name=name||'x' WHERE rowid=(SELECT MIN(rowid) FROM containers)`); err != nil {
		t.Fatal(err)
	}
	memoCount(t, s, "t1", img, &n)
	if n != 2 {
		t.Fatalf("the read did not run again after a write of containers: %d", n)
	}
	// a read that names a table without a counter is kept by the data version only
	un := []string{`SELECT 1 FROM assessments`}
	var m int
	memoCount(t, s, "t2", un, &m)
	memoCount(t, s, "t2", un, &m)
	if m != 1 {
		t.Fatalf("an untracked read ran %d times", m)
	}
	if err := s.SaveScan(ctx, "h01", "x", "db", nil); err != nil {
		t.Fatal(err)
	}
	memoCount(t, s, "t2", un, &m)
	if m != 2 {
		t.Fatalf("an untracked read must run again after any commit: %d", m)
	}
}

// TestHostRowsPatchEqualsTheTable: memoHostRows after commits that wrote some hosts gives the rows of the table
// (only the written hosts are read again); a commit that wrote another table that the read names, a tenant move,
// reads everything again.
func TestHostRowsPatchEqualsTheTable(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	type row struct{ host, vuln, title string }
	const q = `SELECT g.host,g.vuln_id,g.title FROM finding_groups g WHERE g.severity<>'LOW' AND ` // + the scope text below
	scope := hostScopeSQL("g.host", "?1")
	full := q + scope
	read := func(hosts []string) ([]row, error) {
		pq := full
		args := []any{TenantScope("b").json()}
		if hosts != nil {
			hj, _ := json.Marshal(hosts)
			pq += ` AND g.host IN (SELECT value FROM json_each(?2))`
			args = append(args, string(hj))
		}
		return queryAll(ctx, s.q(), pq, func(r *sql.Rows, x *row) error { return r.Scan(&x.host, &x.vuln, &x.title) }, args...)
	}
	get := func() []row {
		t.Helper()
		rs, err := memoHostRows(ctx, s, "hostrows-test", "finding_groups", []string{full}, func(r *row) string { return r.host },
			func() ([]row, error) { return read(nil) }, read)
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	sorted := func(rs []row) []row {
		rs = slices.Clone(rs)
		slices.SortFunc(rs, func(a, b row) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		return rs
	}
	check := func(step string) {
		t.Helper()
		want, err := read(nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := get(); !reflect.DeepEqual(sorted(got), sorted(want)) {
			t.Fatalf("%s: kept rows differ from the table:\n kept  %v\n table %v", step, got, want)
		}
	}
	check("start")
	check("again")
	patched0 := memoHostPatched.Load()
	for i, h := range []string{"h01", "h04", "h01"} {
		fs := []Finding{
			{Pkg: "openssl", Installed: "3", VulnID: fmt.Sprintf("CVE-2026-90%02d", i), Severity: "HIGH", FixedVersion: "4", Status: "affected", Title: "scan " + fmt.Sprint(i)},
			{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-0001", Severity: "CRITICAL", FixedVersion: "6", Status: "affected", Title: "bash"},
		}
		if err := s.SaveScan(ctx, h, "x", "db", fs); err != nil {
			t.Fatal(err)
		}
		check("after a scan of " + h)
	}
	if memoHostPatched.Load() == patched0 {
		t.Fatal("no read was patched by host: the kept rows were read again for all hosts")
	}
	// a host that has no rows any more
	if err := s.SaveScan(ctx, "h01", "x", "db", nil); err != nil {
		t.Fatal(err)
	}
	check("after an empty scan")
	// the tenant move changes which hosts the scope text lets through: the text names hosts, so the read runs again
	if _, err := s.db.Exec(`UPDATE hosts SET tenant_id='zz' WHERE name='h04'`); err != nil {
		t.Fatal(err)
	}
	check("after a tenant move")
	for _, r := range get() {
		if r.host == "h04" {
			t.Fatal("the rows of a host that left the scope are still listed")
		}
	}
}

// TestKeptReadsAfterCommitEqualTheTables: the CVE page (with its header: act-now hosts, funnel, pair counts)
// read with the kept results on gives what the tables give, after each kind of commit: scans of hosts (the kept
// reads are patched by host), a write of the UI (an assessment, shown at once), a tenant move, an image scan
// (the table counters of the image side) and a feed write. Every step reads with the kept results first, so the
// next step patches or keeps what that read left.
func TestKeptReadsAfterCommitEqualTheTables(t *testing.T) {
	if !runInOwnProcess(t) {
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	defer func(n int) { dvMemoMax = n }(dvMemoMax)
	dvMemoMax = 100000 // the many scopes and filters of this test must not clear the kept results
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("none")}
	var filters []CombinedFilter
	for _, fix := range []string{"", FixAvailable, FixNone} {
		for _, pr := range []string{"", TierNow} {
			filters = append(filters, CombinedFilter{Fix: fix, Priority: pr, Park: true})
		}
	}
	filters = append(filters, CombinedFilter{FindingFilter: FindingFilter{Severity: "HIGH"}, Park: true}, CombinedFilter{Location: LocContainer, Park: true}, CombinedFilter{Location: LocHost, Park: true},
		CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}, Park: true}, CombinedFilter{FindingFilter: FindingFilter{Query: "CVE-2026-000"}, Park: true, Priority: TierNow},
		CombinedFilter{FindingFilter: FindingFilter{Query: "openssl"}, Park: true, Fix: FixAvailable})
	run := func(kept bool) []CVEGroupList {
		defer func(b bool) { useDVMemo = b }(useDVMemo)
		useDVMemo = kept
		var out []CVEGroupList
		// the sort by hosts puts the CVEs on most hosts on the page: the package names of the page CVEs (kept by host) are read for many hosts
		for _, spec := range []CVESpec{{Limit: 5}, {Sort: "hosts", Desc: true, Limit: 5}} {
			for _, sc := range scopes {
				for _, f := range filters {
					gl, err := s.ListCVEPage(ctx, sc, f, spec)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, gl)
				}
			}
		}
		return out
	}
	var last []CVEGroupList
	check := func(step string) []CVEGroupList {
		t.Helper()
		want, got := run(false), run(true)
		for i := range want {
			if !reflect.DeepEqual(want[i], got[i]) {
				t.Fatalf("%s: result %d differs:\n tables %+v\n kept   %+v", step, i, want[i], got[i])
			}
		}
		_ = run(true) // the second read takes the kept results
		last = got
		return got
	}
	check("start")
	scan := func(host string, i int) {
		t.Helper()
		fs := []Finding{
			{Pkg: "openssl", Installed: "3", VulnID: fmt.Sprintf("CVE-2026-%04d", i), Severity: "CRITICAL", FixedVersion: "4", Status: "affected", Title: "scan", AttackVector: "network", RemoteUnauth: true},
			{Pkg: "bash", Installed: "5", VulnID: "CVE-2026-0001", Severity: "HIGH", FixedVersion: "6", Status: "affected", Title: "bash", AttackVector: "local"},
			{Pkg: "linux-image-6.1.0-18-amd64", Installed: "6.1.76-1", SourceName: "linux", SourceVersion: "6.1.76-1", VulnID: "CVE-2026-0002", Severity: "HIGH", FixedVersion: "6.1.99-1", Status: "affected", Title: "kernel"},
		}
		if err := s.SaveScan(ctx, host, "x", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	patched0 := memoHostPatched.Load()
	scan("h00", 3)
	check("scan of h00")
	scan("h04", 6)
	check("scan of h04")
	scan("h00", 10)
	check("second scan of h00")
	// a package name of a page CVE appears on one host and leaves again: the kept package names follow
	scanPkg := func(host, pkg string) {
		t.Helper()
		fs := []Finding{{Pkg: pkg, Installed: "1", VulnID: "CVE-2026-0001", Severity: "HIGH", FixedVersion: "2", Status: "affected", Title: "bash", AttackVector: "local"}}
		if err := s.SaveScan(ctx, host, "x", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	scanPkg("h05", "libzsh")
	check("a new package name on h05")
	scanPkg("h05", "libzsh2")
	check("the package name of h05 changed")
	scan("h05", 11)
	check("the package name left h05")
	if memoHostPatched.Load() == patched0 {
		t.Error("no kept read was patched by host")
	}
	// a write of the UI shows at once: the list is not the one of the step before
	var vuln string
	if err := s.db.QueryRow(`SELECT vuln_id FROM finding_groups WHERE host='h02' AND ecosystem='os' AND fixed_version<>'' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	before := last
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	after := check("after an assessment")
	if reflect.DeepEqual(before, after) {
		t.Error("an assessment written by the UI does not show on the next read")
	}
	// the assessed host is scanned again: its assessed groups (kept by host, with the assessed pairs in the key) are read again
	scan("h02", 20)
	check("scan of the assessed host")
	// a second pair is assessed: the pairs of the key change
	if err := s.db.QueryRow(`SELECT vuln_id FROM finding_groups WHERE host='h03' AND ecosystem='os' AND fixed_version<>'' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h03", VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	check("after a second assessment")
	scan("h03", 21)
	check("scan of the second assessed host")
	if _, err := s.db.Exec(`UPDATE hosts SET tenant_id='a' WHERE name='h02'`); err != nil {
		t.Fatal(err)
	}
	check("after a tenant move")
	fs := []Finding{{Pkg: "lib1", Installed: "1", VulnID: "CVE-2026-0006", Severity: "CRITICAL", Status: "affected", Title: "img", AttackVector: "network", FixedVersion: "2"}}
	dg := fmt.Sprintf("sha256:%064d", 1)
	if err := s.SaveImageScan(ctx, dg, "reg.example/team/app1@"+dg, "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	check("after an image scan")
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0003", DateAdded: "2026-01-01"}}, "2026-02-01"); err != nil {
		t.Fatal(err)
	}
	check("after a feed write")
	scan("h06", 12)
	check("scan of h06")
}

// TestPageFunnelIgnoresTheSearch: the funnel of the CVE page, whose exception rows are read beside the rows of the
// page (section 27), equals the funnel read alone for the same filter, also with a search or a flag filter that
// matches none of the rows of an assessed pair.
func TestPageFunnelIgnoresTheSearch(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	defer func() { funnelExcEarly, useFunnelMemo = true, true }()
	useFunnelMemo = false // both reads compute the funnel
	var vuln string
	if err := s.db.QueryRow(`SELECT vuln_id FROM finding_groups WHERE host='h02' AND ecosystem='os' AND fixed_version<>'' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	// the page reads in goroutines only on a pool with idle connections (canFan)
	pool, err := OpenReadPool(s, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pool.WarmConns(ctx)
	started := funnelExcStarted.Load()
	for _, f := range []CombinedFilter{
		{FindingFilter: FindingFilter{Query: "no-such-package-text"}, Park: true},
		{FindingFilter: FindingFilter{Query: "lib"}, Park: true},
		{FindingFilter: FindingFilter{Query: "openssl"}, Park: true, Fix: FixAvailable},
		{FindingFilter: FindingFilter{Severity: "CRITICAL"}, Park: true},
		{Park: true},
	} {
		gl, err := pool.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		funnelExcEarly = false // the funnel reads its exception rows itself, after the page rows
		wl, err := pool.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5})
		funnelExcEarly = true
		if err != nil {
			t.Fatal(err)
		}
		want := wl.Funnel
		if !reflect.DeepEqual(gl.Funnel, want) {
			t.Errorf("filter %+v: the funnel of the page differs:\n page  %+v\n alone %+v", f.FindingFilter, gl.Funnel, want)
		}
	}
	if funnelExcStarted.Load() == started {
		t.Error("the funnel's exception rows were never read beside the page rows")
	}
}
