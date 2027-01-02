package store

import (
	"context"
	"fmt"
	"hash/maphash"
	"reflect"
	"strings"
	"testing"
	"time"
)

// withRowCols runs fn with the column copy forced on (every search is broad) and off.
func withRowCols(on bool, fn func()) {
	oldUse, oldHits, oldWide, oldKeyed := useRowCols, rowColsBroadHits, rowColsWideHosts, rowColsKeyedBuild
	useRowCols, rowColsBroadHits, rowColsWideHosts, rowColsKeyedBuild = on, 0, 0, on
	defer func() {
		useRowCols, rowColsBroadHits, rowColsWideHosts, rowColsKeyedBuild = oldUse, oldHits, oldWide, oldKeyed
	}()
	fn()
}

// TestRowColsEqualTables compares every read that the column copy answers with the same read
// through the tables: the CVE view and the findings view of a search, for several scopes, fix,
// priority and location filters, with parking on.
func TestRowColsEqualTables(t *testing.T) {
	if !runInOwnProcess(t) {
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	s.SetClock(func() time.Time { return time.Now().Add(72 * time.Hour) })
	defer s.SetClock(time.Now)
	queries := []string{"lib1", "lib", "LIB3", "CVE-2026-000", "img", "h0", "li", "a%b", "zzzz", "CVE-2026-0001"}
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("none"), {}}
	var filters []CombinedFilter
	for _, q := range queries {
		for _, fix := range []string{"", FixAvailable, FixNone, FixParked} {
			for _, pr := range []string{"", TierNow, TierSoon} {
				for _, loc := range []string{"", LocHost, LocContainer} {
					filters = append(filters, CombinedFilter{FindingFilter: FindingFilter{Query: q}, Fix: fix, Priority: pr, Location: loc, Park: true})
				}
			}
		}
	}
	if raceEnabled {
		scopes = scopes[:2]
		filters = filters[:len(filters)/4]
	}
	type result struct {
		cves   []CVEGroupList
		finds  []CVEGroupList
		combs  []CombinedList
		counts []CombinedList
	}
	run := func(on bool) []result {
		var out []result
		withRowCols(on, func() {
			for _, sc := range scopes {
				var r result
				for _, f := range filters {
					for _, spec := range []CVESpec{{Limit: 15}, {Sort: "hosts", Desc: true, Limit: 7, Offset: 3}, {Sort: "findings", Limit: 30}} {
						l, err := s.ListCVEPage(ctx, sc, f, spec)
						if err != nil {
							t.Fatal(err)
						}
						r.cves = append(r.cves, l)
					}
					gl, cl, err := s.ListFindingsPage(ctx, sc, f, 0, 12)
					if err != nil {
						t.Fatal(err)
					}
					r.finds = append(r.finds, gl)
					r.combs = append(r.combs, cl)
					l, err := s.ListCombinedPage(ctx, sc, f, 2, 9)
					if err != nil {
						t.Fatal(err)
					}
					r.counts = append(r.counts, l)
				}
				out = append(out, r)
			}
		})
		return out
	}
	want := run(false)
	got := run(true)
	h := s.rowColsHolder()
	if h.cur == nil {
		t.Fatal("the column copy was never built: the test compares nothing")
	}
	n := 0
	for i := range want {
		for _, pair := range [][2]any{{want[i].cves, got[i].cves}, {want[i].finds, got[i].finds}, {want[i].combs, got[i].combs}, {want[i].counts, got[i].counts}} {
			if !reflect.DeepEqual(pair[0], pair[1]) {
				t.Fatalf("scope %v: the copy answers differently from the tables", scopes[i])
			}
			n++
		}
	}
	t.Logf("%d result groups equal (%d filters, %d scopes)", n, len(filters), len(scopes))
	verifyAggregates(t, s, "row columns")
	// the verification sees a copy that differs from the tables
	h.cur.gSt[0] ^= 1
	bad, err := s.VerifyAggregates(ctx)
	h.cur.gSt[0] ^= 1
	if err != nil || len(bad) != 1 {
		t.Fatalf("a changed copy must be reported once: %v %v", bad, err)
	}
}

// TestRowColsFollowCommits: a write makes the copy stale, the next read sees the new rows.
func TestRowColsFollowCommits(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	withRowCols(true, func() {
		f := CombinedFilter{FindingFilter: FindingFilter{Query: "newlib"}}
		l, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		if l.Findings != 0 {
			t.Fatalf("before the write: %d findings", l.Findings)
		}
		if err := s.SaveImageScan(ctx, fmt.Sprintf("sha256:%064d", 0), "reg.example/team/app0@x", "db", 0,
			[]Finding{{Pkg: "newlib", Installed: "1", VulnID: "CVE-2026-7777", Severity: "HIGH", Status: "affected", Title: "t", AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}}); err != nil {
			t.Fatal(err)
		}
		l, err = s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		if l.Findings == 0 {
			t.Fatal("the copy did not follow the commit")
		}
		var want CVEGroupList
		withRowCols(false, func() { want, err = s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5}) })
		if err != nil || !reflect.DeepEqual(l, want) {
			t.Fatalf("after the write the copy differs from the tables (err %v)", err)
		}
	})
}

// TestPackageVulnSortFromStatsEqualsScan: the sorts by vulnerability take their packages from
// package_stats; the answer equals the grouped scan, for every kind, search text and sort.
func TestPackageVulnSortFromStatsEqualsScan(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := pkgFixture(t)
	ctx := context.Background()
	if err := s.SaveScan(ctx, "a1", "x", "db", []Finding{watchFinding("CVE-2026-0301", "libssl3", "9"), watchFinding("CVE-2026-0302", "curl", "9")}); err != nil {
		t.Fatal(err)
	}
	run := func(fast bool) []PackageInventory {
		old := usePackageStatsForVulnSort
		usePackageStatsForVulnSort = fast
		defer func() { usePackageStatsForVulnSort = old }()
		var out []PackageInventory
		for _, sc := range []Scope{AllScope, TenantScope("a")} {
			for _, kind := range []string{"", "os", "pypi", "nokind"} {
				for _, q := range []string{"", "ssl", "SSL3", "openssl", "li", "requests", "zzz", "a,b"} {
					for _, srt := range []string{"", "worst", "cves"} {
						for _, desc := range []bool{false, true} {
							inv, err := s.PackageInventoryScoped(ctx, sc, PackageFilter{Kind: kind, Query: q, Sort: srt, Desc: desc, Limit: 3, Offset: 1})
							if err != nil {
								t.Fatal(err)
							}
							out = append(out, inv)
						}
					}
				}
			}
		}
		return out
	}
	want, got := run(false), run(true)
	for i := range want {
		if !reflect.DeepEqual(want[i], got[i]) {
			t.Fatalf("case %d differs:\n scan  %+v\n stats %+v", i, want[i], got[i])
		}
	}
}

// TestPackageVulnMapProbeEqualsScan: the vulnerability numbers of a few package names, read by
// host and name, equal the numbers the whole scan gives for them.
func TestPackageVulnMapProbeEqualsScan(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	for _, h := range []string{"a1", "a2", "b1"} {
		if err := s.SaveScan(ctx, h, "x", "db", []Finding{watchFinding("CVE-2026-0301", "libssl3", "9"), watchFinding("CVE-2026-0302", "curl", "9"), watchFinding("CVE-2026-0303", "curl", "9")}); err != nil {
			t.Fatal(err)
		}
	}
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b")} {
		all, err := s.packageVulnMap(ctx, sc, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, names := range [][]string{{"curl"}, {"libssl3", "curl", "nothing"}, {"nothing"}, {}} {
			got, err := s.packageVulnMap(ctx, sc, names)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]pkgVuln{}
			for k, v := range all {
				for _, n := range names {
					if strings.HasSuffix(k, "\x1f"+n) {
						want[k] = v
					}
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("scope %v names %v: probe %v, scan %v", sc, names, got, want)
			}
		}
	}
}

// The sorted-page oracle again with the column copy forced on: every search reads the copy, the keyed
// sorts read their classes from it.
func TestListCombinedPageEqualsSortedSlowRowCols(t *testing.T) {
	if !runInOwnProcess(t) {
		return
	}
	before := rowColsReads.Load()
	withRowCols(true, func() { listCombinedPageEqualsSortedSlow(t) })
	if rowColsReads.Load() == before {
		t.Fatal("no key class was read from the copy: the test compares nothing")
	}
}

// TestPackageVulnMapMemoFollowsCommits: the kept map of every package is the map the read gives, also
// after a write.
func TestPackageVulnMapMemoFollowsCommits(t *testing.T) {
	t.Parallel()
	s := pkgFixture(t)
	ctx := context.Background()
	check := func(step string) map[string]pkgVuln {
		got, err := s.packageVulnMapAll(ctx, AllScope)
		if err != nil {
			t.Fatal(err)
		}
		want, err := s.packageVulnMapQuery(ctx, AllScope, nil, s.nowStr())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: kept %v, read %v (%v)", step, got, want, err)
		}
		return got
	}
	check("empty")
	check("again") // from the memo
	if err := s.SaveScan(ctx, "a1", "x", "db", []Finding{watchFinding("CVE-2026-0301", "libssl3", "9")}); err != nil {
		t.Fatal(err)
	}
	if m := check("after the scan"); m["os\x1flibssl3"].n != 1 {
		t.Fatalf("the new finding is missing: %v", m)
	}
	// an assessment in force takes the finding out of the map until it expires: the kept map ends with it
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "a1", VulnID: "CVE-2026-0301", State: AssessNotAffected,
		Justification: Justifications[0], Note: "not reachable", ExpiryDays: 3}); err != nil {
		t.Fatal(err)
	}
	if m := check("assessed"); m["os\x1flibssl3"].n != 0 {
		t.Fatalf("the assessed finding is still counted: %v", m)
	}
	s.SetClock(func() time.Time { return time.Now().Add(100 * 24 * time.Hour) })
	defer s.SetClock(time.Now)
	if m := check("expired"); m["os\x1flibssl3"].n != 1 {
		t.Fatalf("the finding is not open again after the expiry: %v", m)
	}
}

// TestRowColsFailureFallsBackToTables: when the copy cannot be built, or its scope read fails, the
// request reads the tables: the answer is the full one, never empty or partial.
func TestRowColsFailureFallsBackToTables(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}}
	var want, wantT CVEGroupList
	var err error
	withRowCols(false, func() {
		if want, err = s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 20}); err != nil {
			t.Fatal(err)
		}
		if wantT, err = s.ListCVEPage(ctx, TenantScope("a"), f, CVESpec{Limit: 20}); err != nil {
			t.Fatal(err)
		}
	})
	if want.Findings == 0 {
		t.Fatal("the world has no match: the test compares nothing")
	}
	defer rowColsFail.Store(false)
	withRowCols(true, func() {
		rowColsFail.Store(true) // the build fails
		got, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 20})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("failed build: %v, answer differs from the tables", err)
		}
		if h := s.rowColsHolder(); h.cur != nil && h.cur.dv == mustDV(t, s) {
			t.Fatal("a failed build left a current copy")
		}
		rowColsFail.Store(false) // build it, then fail the scope read of a tenant scope
		if _, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 20}); err != nil {
			t.Fatal(err)
		}
		if s.rowColsHolder().cur == nil {
			t.Fatal("the copy was not built")
		}
		rowColsFail.Store(true)
		gotT, err := s.ListCVEPage(ctx, TenantScope("a"), f, CVESpec{Limit: 20})
		if err != nil || !reflect.DeepEqual(gotT, wantT) {
			t.Fatalf("failed scope read: %v, answer differs from the tables", err)
		}
	})
}

func mustDV(t *testing.T, s *Store) int64 {
	t.Helper()
	_, dv, ok := s.rowColsHolder().state(context.Background(), s.path)
	if !ok {
		t.Fatal("no data version")
	}
	return dv
}

// TestRowColsRefreshByMarks: a commit makes the copy stale. A commit of other tables keeps its rows, a
// scan of one host or one image reads only that host or digest again, and after each step the copy
// equals the tables (VerifyAggregates) and answers like the tables.
func TestRowColsRefreshByMarks(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}}
	answers := func() []any {
		gl, cl, err := s.ListFindingsPage(ctx, AllScope, f, 0, 12)
		if err != nil {
			t.Fatal(err)
		}
		l, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return []any{gl, cl, l}
	}
	same := func(step string) {
		t.Helper()
		got := answers()
		var want []any
		withRowCols(false, func() { want = answers() })
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: the copy answers differently from the tables", step)
		}
		verifyAggregates(t, s, step)
	}
	withRowCols(true, func() {
		same("first build")
		h := s.rowColsHolder()
		first := h.cur
		if first == nil || first.dv != mustDV(t, s) {
			t.Fatal("no current copy")
		}
		builds, patches := rowColsBuilds.Load(), rowColsPatches.Load()
		// a commit of tables the copy is not made of: its rows are kept
		if _, err := s.db.ExecContext(ctx, `INSERT INTO summary_state(k,v) VALUES('rowcols_test','x') ON CONFLICT(k) DO UPDATE SET v=v||'x'`); err != nil {
			t.Fatal(err)
		}
		if first.dv == mustDV(t, s) {
			t.Fatal("a commit did not change the data version")
		}
		same("other tables")
		if h.cur == first || h.cur.dv != mustDV(t, s) || &h.cur.gV[0] != &first.gV[0] || &h.cur.iV[0] != &first.iV[0] {
			t.Fatal("the stale copy was not refreshed with its rows kept")
		}
		// a scan of one host
		var fs []Finding
		for c := 0; c < 12; c++ {
			fs = append(fs, Finding{Pkg: fmt.Sprintf("libnew%d", c%3), Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", 100+c), Severity: "HIGH", Status: "affected",
				Title: "new title", AttackVector: "network", PrivRequired: "none", Impact: "code-exec", RemoteUnauth: c%2 == 0, FixedVersion: []string{"", "2"}[c%2]})
		}
		if err := s.SaveScan(ctx, "h03", "in", "db", fs); err != nil {
			t.Fatal(err)
		}
		same("scan of one host")
		// a scan of a host that is new
		if err := s.SaveScan(ctx, "h77", "in", "db", fs[:5]); err != nil {
			t.Fatal(err)
		}
		same("scan of a new host")
		// a scan of one image
		if err := s.SaveImageScan(ctx, fmt.Sprintf("sha256:%064d", 1), "reg.example/team/app1@x", "db", 0, []Finding{{Pkg: "libimg", Installed: "2", VulnID: "CVE-2026-8888", Severity: "CRITICAL", Status: "affected",
			Title: "t", AttackVector: "network", PrivRequired: "none", Impact: "code-exec", RemoteUnauth: true}}); err != nil {
			t.Fatal(err)
		}
		same("scan of one image")
		// a host without findings: its rows go
		if err := s.SaveScan(ctx, "h03", "in", "db", nil); err != nil {
			t.Fatal(err)
		}
		same("scan without findings")
		// an in-place update of a column that the copy reads, also one that only a generated column
		// (tier_rank) reads: the marks follow it. The other derived tables are not kept up to date by a
		// plain UPDATE, so the copy is compared with a fresh read, not with VerifyAggregates.
		for _, u := range []string{
			`UPDATE finding_groups SET priv_required='low' WHERE host='h02'`,
			`UPDATE finding_groups SET pkg=pkg||'x' WHERE host='h04'`,
			`UPDATE image_findings SET priv_required='high' WHERE digest=(SELECT MIN(digest) FROM image_findings)`,
		} {
			if _, err := s.db.ExecContext(ctx, u); err != nil {
				t.Fatal(err)
			}
			answers() // brings the copy up to date
			cur := h.cur
			if cur == nil || cur.dv != mustDV(t, s) {
				t.Fatalf("%s: no current copy", u)
			}
			fresh, err := buildRowCols(ctx, s.db, cur.dv, nil, false)
			if err != nil || fresh == nil {
				t.Fatal(err)
			}
			seed := maphash.MakeSeed()
			cg, ci := cur.hashes(seed)
			fg, fi := fresh.hashes(seed)
			if !colsHashEqual(cg, fg) || !colsHashEqual(ci, fi) {
				t.Fatalf("%s: the copy differs from the tables", u)
			}
		}
		if rowColsBuilds.Load() != builds {
			t.Fatalf("%d builds from nothing, want none", rowColsBuilds.Load()-builds)
		}
		if rowColsPatches.Load()-patches < 5 {
			t.Fatalf("%d refreshes by marks, want at least 5", rowColsPatches.Load()-patches)
		}
	})
}

// TestRowColsRefreshFallbacks: a change of too many rows builds the copy from nothing; a failed refresh
// leaves the answer to the tables and the next read builds again.
func TestRowColsRefreshFallbacks(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}}
	run := func() CVEGroupList {
		l, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	oldShare, oldSlack := rowColsPatchShare, rowColsPatchSlack
	defer func() { rowColsPatchShare, rowColsPatchSlack = oldShare, oldSlack; rowColsPatchFail.Store(false) }()
	withRowCols(true, func() {
		run()
		write := func(host string) {
			if err := s.SaveScan(ctx, host, "in", "db", []Finding{{Pkg: "libz", Installed: "1", VulnID: "CVE-2026-0002", Severity: "HIGH", Status: "affected", Title: "t",
				AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}}); err != nil {
				t.Fatal(err)
			}
		}
		// too many rows to read again: a build from nothing
		rowColsPatchShare, rowColsPatchSlack = 1_000_000, 0
		builds := rowColsBuilds.Load()
		write("h02")
		got := run()
		if rowColsBuilds.Load() != builds+1 {
			t.Fatal("a change of many rows did not build the copy from nothing")
		}
		var want CVEGroupList
		withRowCols(false, func() { want = run() })
		if !reflect.DeepEqual(got, want) {
			t.Fatal("answer after the build differs from the tables")
		}
		verifyAggregates(t, s, "after the build")
		// a refresh that fails: the tables answer, the copy is dropped, the next read builds it
		rowColsPatchShare, rowColsPatchSlack = oldShare, oldSlack
		builds = rowColsBuilds.Load()
		rowColsPatchFail.Store(true)
		write("h04")
		got = run()
		withRowCols(false, func() { want = run() })
		if !reflect.DeepEqual(got, want) {
			t.Fatal("failed refresh: the answer differs from the tables")
		}
		// the half changed copy was dropped: a later read of the same request built it again from nothing
		if rowColsBuilds.Load() != builds+1 {
			t.Fatal("a failed refresh did not drop the copy")
		}
		rowColsPatchFail.Store(false)
		verifyAggregates(t, s, "after the failed refresh")
	})
}

// TestRowColsWideShapesEqualTables: the filters that the copy knows besides the search text (host set,
// severity, vector, impact, remote, with and without hiding unknown values) give the same answers
// through the copy as through the tables, with and without a search text.
func TestRowColsWideShapesEqualTables(t *testing.T) {
	if !runInOwnProcess(t) {
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	s.SetParkDays(1)
	var filters []CombinedFilter
	for _, q := range []string{"", "lib"} {
		for _, sev := range []string{"", "HIGH", "UNKNOWN"} {
			for _, vec := range []string{"", "network", "local"} {
				for _, imp := range []string{"", "code-exec"} {
					for _, rem := range []bool{false, true} {
						for _, hide := range []bool{false, true} {
							for _, hosts := range [][]string{nil, {}, {"h00", "h02", "h03", "nohost"}} {
								fix := []string{"", FixAvailable, FixNone}[len(filters)%3]
								filters = append(filters, CombinedFilter{FindingFilter: FindingFilter{Query: q, Severity: sev, Vector: vec, Impact: imp, RemoteUnauth: rem, HideUnknown: hide, Hosts: hosts}, Fix: fix})
							}
						}
					}
				}
			}
		}
	}
	scopes := []Scope{AllScope, TenantScope("a")}
	if raceEnabled {
		filters = filters[:len(filters)/6]
	}
	run := func(on bool) []any {
		var out []any
		withRowCols(on, func() {
			for _, sc := range scopes {
				for _, f := range filters {
					l, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 20})
					if err != nil {
						t.Fatal(err)
					}
					gl, cl, err := s.ListFindingsPage(ctx, sc, f, 0, 12)
					if err != nil {
						t.Fatal(err)
					}
					out = append(out, l, gl, cl)
				}
			}
		})
		return out
	}
	want := run(false)
	before := rowColsReads.Load()
	got := run(true)
	if rowColsReads.Load() == before {
		t.Fatal("the copy answered nothing: the test compares nothing")
	}
	for i := range want {
		if !reflect.DeepEqual(want[i], got[i]) {
			t.Fatalf("answer %d of %d differs between the copy and the tables", i, len(want))
		}
	}
	verifyAggregates(t, s, "wide shapes")
}
