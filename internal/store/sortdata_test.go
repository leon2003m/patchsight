package store

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// vendorWorld gives the hosts of a test world an OS and the vendor feed some verdicts,
// so that the vendor ranks of the groups differ. The OS is written directly: the feed
// replacement then rewrites every rank, as it does in production.
func vendorWorld(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		id, ver := "debian", "12"
		switch i % 3 {
		case 1:
			id, ver = "ubuntu", "22.04"
		case 2:
			id, ver = "rocky", "9.3"
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE hosts SET os_id=?, os_version=? WHERE name=?`, id, ver, fmt.Sprintf("h%02d", i)); err != nil {
			t.Fatal(err)
		}
	}
	picksAfterOSChange(t, s) // the test wrote hosts.os_id directly: a snapshot would pick the versions again
	verdicts := []string{VerdictAffected, VerdictWontFix, VerdictDeferred, VerdictMinor, VerdictNotAffected, VerdictUnknown}
	var rows []VendorVerdict
	for c := 0; c < 25; c++ {
		id := fmt.Sprintf("CVE-2026-%04d", c)
		rows = append(rows, VendorVerdict{Source: VendorDebian, Release: "bookworm", Pkg: "openssl", CVE: id, Verdict: verdicts[c%len(verdicts)], URL: "https://x/" + id})
		if c%3 == 0 { // the source package wins over the binary one
			rows = append(rows, VendorVerdict{Source: VendorDebian, Release: "bookworm", Pkg: "bash", CVE: id, Verdict: verdicts[(c+2)%len(verdicts)]})
		}
		if c%4 == 1 {
			rows = append(rows, VendorVerdict{Source: VendorUbuntu, Release: "jammy", Pkg: "openssl", CVE: id, Verdict: VerdictAffected})
		}
		if c%5 == 2 {
			rows = append(rows, VendorVerdict{Source: VendorRedHat, Release: "9", Pkg: "openssl", CVE: id, Verdict: VerdictNotAffected})
		}
	}
	if err := s.ReplaceVendorSource(ctx, VendorDebian, slices.DeleteFunc(slices.Clone(rows), func(v VendorVerdict) bool { return v.Source != VendorDebian }), "d"); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{VendorUbuntu, VendorRedHat} {
		if err := s.ReplaceVendorSource(ctx, src, slices.DeleteFunc(slices.Clone(rows), func(v VendorVerdict) bool { return v.Source != src }), "d"); err != nil {
			t.Fatal(err)
		}
	}
}

// rankOfVerdict and rankOfVex are the documented ranks (sortdata.go), written out once more.
func rankOfVerdict(v string) int {
	switch v {
	case VerdictAffected:
		return 0
	case VerdictWontFix:
		return 1
	case VerdictDeferred:
		return 2
	case VerdictMinor:
		return 3
	case VerdictNotAffected:
		return 5
	}
	return 4
}

func rankOfVex(status string) int {
	switch status {
	case "affected":
		return 0
	case "under_investigation":
		return 2
	case "not_affected", "fixed":
		return 5
	}
	return 4
}

// vexRankFn builds the rank function that the tests of the "vex" sort of the findings view
// use: the rank of a listed finding, from the vendor verdict (host groups) or the VEX
// status, through the public lookup VerdictsOf (not the stored rank).
func vexRankFn(t *testing.T, s *Store, all []ListedFinding) func(ListedFinding) int {
	t.Helper()
	var hostFs []Finding
	for _, l := range all {
		if l.Container == "" {
			hostFs = append(hostFs, l.Finding)
		}
	}
	vs, err := s.VerdictsOf(context.Background(), hostFs)
	if err != nil {
		t.Fatal(err)
	}
	return func(l ListedFinding) int {
		if l.Container != "" {
			if l.Vex == nil {
				return rankNoStatement
			}
			return rankOfVex(l.Vex.Status)
		}
		if v, ok := vs[VerdictKeyOf(l.Finding)]; ok {
			return rankOfVerdict(v.Verdict)
		}
		return rankNoStatement
	}
}

// sortKeyOracle is the package list and the rank of every CVE in a scope, computed in Go
// from the rows with the public lookups: every host group (its verdict by VerdictsOf) and
// every container finding of the scope.
func sortKeyOracle(t *testing.T, s *Store, sc Scope) map[string]struct {
	names []string
	rank  int
} {
	t.Helper()
	ctx := context.Background()
	inScope := map[string]bool{}
	hs, err := queryAll(ctx, s.db, `SELECT name, COALESCE(tenant_id,'') FROM hosts`, func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if sc.All || slices.Contains(sc.Tenants, h[1]) {
			inScope[h[0]] = true
		}
	}
	names := map[string]map[string]bool{}
	ranks := map[string]int{}
	add := func(v, name string, r int) {
		if names[v] == nil {
			names[v] = map[string]bool{}
			ranks[v] = r
		}
		names[v][name] = true
		ranks[v] = min(ranks[v], r)
	}
	gs, err := queryAll(ctx, s.db, `SELECT host,vuln_id,source_name,pkg FROM finding_groups`, func(r *sql.Rows, x *Finding) error {
		return r.Scan(&x.Host, &x.VulnID, &x.SourceName, &x.Pkg)
	})
	if err != nil {
		t.Fatal(err)
	}
	var visible []Finding
	for _, g := range gs {
		if inScope[g.Host] {
			visible = append(visible, g)
		}
	}
	vs, err := s.VerdictsOf(ctx, visible)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range visible {
		name := g.SourceName
		if name == "" {
			name = g.Pkg
		}
		r := rankNoStatement
		if v, ok := vs[VerdictKeyOf(g)]; ok {
			r = rankOfVerdict(v.Verdict)
		}
		add(g.VulnID, name, r)
	}
	type crow struct{ host, vuln, pkg, vex string }
	cs, err := queryAll(ctx, s.db, `SELECT c.host,i.vuln_id,i.pkg,i.vex_status FROM containers c JOIN image_scans s ON s.digest=c.image_digest AND s.ok=1
 JOIN image_findings i ON i.digest=c.image_digest WHERE c.scan_ref<>''`, func(r *sql.Rows, x *crow) error { return r.Scan(&x.host, &x.vuln, &x.pkg, &x.vex) })
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if inScope[c.host] {
			add(c.vuln, c.pkg, rankOfVex(c.vex))
		}
	}
	out := map[string]struct {
		names []string
		rank  int
	}{}
	for v, set := range names {
		var ns []string
		for n := range set {
			ns = append(ns, n)
		}
		slices.Sort(ns)
		out[v] = struct {
			names []string
			rank  int
		}{ns, ranks[v]}
	}
	return out
}

// The sorts "pkgs" and "vendor" of the CVE view equal a stable sort of the ranking by the keys
// computed in Go, for every scope (also several tenants), filter, direction and page.
func TestCVEViewSortsByPackagesAndVendor(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	vendorWorld(t, s)
	ctx := context.Background()
	verifyAggregates(t, s, "vendor world")
	filters := []CombinedFilter{
		{Park: true}, {Park: true, FindingFilter: FindingFilter{Severity: "HIGH"}}, {Park: true, FindingFilter: FindingFilter{Host: "h00"}},
		{Park: true, FindingFilter: FindingFilter{Query: "lib"}}, {Park: true, Priority: TierNow}, {Park: true, Priority: TierWatch}, {Park: true, Fix: FixNone},
		{Park: true, Location: LocContainer}, {Park: true, Location: LocHost},
	}
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b")}
	if raceEnabled {
		scopes, filters = scopes[:2], filters[:3]
	}
	checked := 0
	for _, sc := range scopes {
		keys := sortKeyOracle(t, s, sc)
		ranks := map[int]bool{}
		for _, k := range keys {
			ranks[k.rank] = true
		}
		if sc.All && len(ranks) < 4 {
			t.Fatalf("the test world has only the ranks %v: the sort is not tested", ranks)
		}
		for _, f := range filters {
			base, err := s.ListCVEPage(ctx, sc, f, CVESpec{Limit: 1 << 20})
			if err != nil {
				t.Fatal(err)
			}
			for _, srt := range []string{"pkgs", "vendor"} {
				for _, desc := range []bool{false, true} {
					rows := slices.Clone(base.Groups)
					slices.SortStableFunc(rows, func(a, b CVEGroup) int {
						ka, kb := keys[a.VulnID], keys[b.VulnID]
						c := 0
						if srt == "pkgs" {
							fa, fb := "", ""
							if len(ka.names) > 0 {
								fa = ka.names[0]
							}
							if len(kb.names) > 0 {
								fb = kb.names[0]
							}
							c = cmp.Or(strings.Compare(fa, fb), cmp.Compare(len(ka.names), len(kb.names)))
						} else {
							c = cmp.Compare(ka.rank, kb.rank)
						}
						if desc {
							c = -c
						}
						return c
					})
					for _, pg := range [][2]int{{0, 1 << 20}, {3, 7}, {0, 5}} {
						got, err := s.ListCVEPage(ctx, sc, f, CVESpec{Sort: srt, Desc: desc, Offset: pg[0], Limit: pg[1]})
						if err != nil {
							t.Fatal(err)
						}
						var gi, ei []string
						for _, g := range got.Groups {
							gi = append(gi, g.VulnID)
						}
						for _, g := range cut(rows, pg[0], pg[0]+pg[1]) {
							ei = append(ei, g.VulnID)
						}
						checked++
						if fmt.Sprint(gi) != fmt.Sprint(ei) {
							t.Fatalf("scope %v filter %+v sort %s desc %v page %v:\n got  %v\n want %v", sc, f, srt, desc, pg, gi, ei)
						}
					}
				}
			}
		}
	}
	t.Logf("%d pages compared", checked)
}

// The sort data follows every write that changes what it reads: a vendor feed, a changed OS
// of a host, a scan that only changes a VEX status or a package name, a host that is gone.
func TestSortSideDataFollowsWrites(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	host := func(name, tenant, osID, osVer string) HostSnapshot {
		return HostSnapshot{Name: name, ZabbixID: name, TenantID: tenant, OS: inventory.OS{ID: osID, Version: osVer},
			Packages:   []inventory.Package{{Name: "libssl3", Version: "3", Arch: "amd64", SourceName: "openssl", SourceVersion: "3"}},
			Containers: []inventory.Container{{Name: "web", ImageRef: "r/web:1", ImageDigest: imgDig(1), ScanRef: "r/web@" + imgDig(1), State: "running"}}, ContainersKnown: true}
	}
	snap := func(hs ...HostSnapshot) {
		t.Helper()
		if err := s.ReplaceSnapshot(ctx, hs); err != nil {
			t.Fatal(err)
		}
	}
	snap(host("a", "t1", "debian", "12"), host("b", "t2", "debian", "12"))
	save := func(h, src string, fixed bool) {
		t.Helper()
		f := Finding{Pkg: "libssl3", Installed: "3", SourceName: src, SourceVersion: "3", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "t", AttackVector: "network", Impact: "code-exec"}
		if fixed {
			f.FixedVersion = "3+fix"
		}
		if err := s.SaveScan(ctx, h, "in", "db", []Finding{f}); err != nil {
			t.Fatal(err)
		}
	}
	save("a", "openssl", false)
	save("b", "openssl", false)
	scanImg := func(vex string) {
		t.Helper()
		if err := s.SaveImageScan(ctx, imgDig(1), "r/web@"+imgDig(1), "db", 0, []Finding{{Pkg: "libz", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected", Title: "i",
			AttackVector: "network", Impact: "code-exec", VexStatus: vex}}); err != nil {
			t.Fatal(err)
		}
	}
	scanImg("")
	verifyAggregates(t, s, "first scans")
	row := func(sc string) (string, int, int) {
		t.Helper()
		var pkgs string
		var n, r int
		if err := s.db.QueryRow(`SELECT pkgs,npk,vrank FROM cve_sort WHERE sc=? AND vuln_id='CVE-1'`, sc).Scan(&pkgs, &n, &r); err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(pkgs, "\n", ","), n, r
	}
	if p, n, r := row("*"); p != "libz,openssl" || n != 2 || r != rankNoStatement {
		t.Fatalf("after the scans: %q %d %d", p, n, r)
	}
	// a vendor verdict for Debian bookworm: the groups of both hosts rank
	if err := s.ReplaceVendorSource(ctx, VendorDebian, []VendorVerdict{{Source: VendorDebian, Release: "bookworm", Pkg: "openssl", CVE: "CVE-1", Verdict: VerdictWontFix}}, "d"); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "vendor feed")
	if _, _, r := row("t1"); r != 1 {
		t.Fatalf("vendor rank %d, want 1", r)
	}
	// host b gets another OS: its verdict goes away, the tenant row of t2 follows
	snap(host("a", "t1", "debian", "12"), host("b", "t2", "ubuntu", "22.04"))
	verifyAggregates(t, s, "OS change")
	if _, _, r := row("t2"); r != rankNoStatement {
		t.Fatalf("rank of t2 after the OS change: %d", r)
	}
	// a scan that only changes a VEX status (the cell is the same)
	scanImg("not_affected")
	verifyAggregates(t, s, "VEX only")
	if _, _, r := row("t2"); r != rankNotAffected && r != rankNoStatement {
		t.Fatalf("rank %d", r)
	}
	// a scan that only renames the package of a group
	save("a", "openssl-src", false)
	verifyAggregates(t, s, "package renamed")
	if p, _, _ := row("t1"); !strings.Contains(p, "openssl-src") || strings.Contains(p, "openssl,") {
		t.Fatalf("t1 packages %q", p)
	}
	// the feed goes away
	if err := s.ClearVendorSource(ctx, VendorDebian); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "feed cleared")
	// a host that is gone loses its rows
	snap(host("a", "t1", "debian", "12"))
	s.SetClock(func() time.Time { return time.Now().Add(1000 * time.Hour) })
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	s.SetClock(time.Now)
	verifyAggregates(t, s, "host gone")
}

// The SQL mapping of a host OS to the vendor source and release equals vendorOf.
func TestVendorSQLMappingEqualsGo(t *testing.T) {
	t.Parallel()
	s := open(t)
	for _, c := range [][2]string{{"debian", "12"}, {"debian", "8"}, {"debian", ""}, {"ubuntu", "22.04"}, {"ubuntu", "21.10"}, {"rocky", "9.3"}, {"rhel", "8"},
		{"centos", "7.9.2009"}, {"almalinux", "10"}, {"alma", "9.3"}, {"redhat", "9"}, {"oracle", "9.3"}, {"fedora", "40"}, {"sles", "15.5"}, {"rocky", "x"}, {"rocky", "123"}, {"rocky", ""}, {"alpine", "3.19"}, {"", ""}, {"rocky", "9a"}} {
		var src, rel *string
		if err := s.db.QueryRow(`SELECT `+vendorSourceSQL("h")+`,`+vendorReleaseSQL("h")+` FROM (SELECT ?1 os_id, ?2 os_version) h`, c[0], c[1]).Scan(&src, &rel); err != nil {
			t.Fatal(err)
		}
		ws, wr := vendorOf(c[0], c[1])
		gs, gr := "", ""
		if src != nil {
			gs = *src
		}
		if rel != nil {
			gr = *rel
		}
		if gs != ws || gr != wr {
			t.Errorf("%v: SQL (%q, %q), Go (%q, %q)", c, gs, gr, ws, wr)
		}
	}
}
