package store

import (
	"context"
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// The SQL tier of finding_groups must be the Go Priority for every input.
func TestFindingGroupsTierMatchesPriority(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	var fs []Finding
	var kevRows []KEVRow
	n := 0
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "odd"} {
		for _, av := range []string{"network", "adjacent", "local", "physical", "unknown", "", "weird"} {
			for _, pr := range []string{"none", "low", "high", "unknown", ""} {
				for _, imp := range []string{"code-exec", "auth-bypass", "privesc", "memory-corruption", "info-leak", "dos", "other", "unknown", "", "weird"} {
					n++
					f := Finding{Pkg: "p", Installed: "1", VulnID: fmt.Sprintf("CVE-%d", n), Severity: sev, Status: "affected", Title: "t",
						AttackVector: av, PrivRequired: pr, Impact: imp, UserInteraction: "none"}
					if n%2 == 0 {
						f.FixedVersion = "2"
					}
					if n%7 == 0 {
						kevRows = append(kevRows, KEVRow{CVE: f.VulnID, DateAdded: "2026-01-01"})
					}
					fs = append(fs, f)
				}
			}
		}
	}
	if err := s.ReplaceKEV(ctx, kevRows, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveScan(ctx, "h", "x", "db", fs); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT severity, attack_vector, priv_required, impact, tier_rank, impact_rank, hasfix, kev FROM finding_groups`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var sev, av, pr, imp string
		var tier, ir, hf, kev int
		if err := rows.Scan(&sev, &av, &pr, &imp, &tier, &ir, &hf, &kev); err != nil {
			t.Fatal(err)
		}
		seen++
		if want := PriorityFix(sev, av, pr, imp, hf == 1, kev == 1); Tiers[tier] != want {
			t.Fatalf("%s/%s/%s/%s fix=%d kev=%d: SQL tier %s, Priority %s", sev, av, pr, imp, hf, kev, Tiers[tier], want)
		}
		if ir != impactRank(imp) {
			t.Fatalf("impact %q: SQL rank %d, Go %d", imp, ir, impactRank(imp))
		}
	}
	if seen != n {
		t.Fatalf("%d groups, want %d", seen, n)
	}
}

// perfWorld builds hosts with kernels, multi-binary groups, assessments, containers
// and image findings, at random, the same every run.
func perfWorld(t *testing.T) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	r := rand.New(rand.NewSource(7))
	sevs := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
	vecs := []string{"network", "local", "adjacent", "physical", "unknown"}
	imps := []string{"code-exec", "privesc", "info-leak", "dos", "other", "unknown", "auth-bypass", "memory-corruption"}
	privs := []string{"none", "low", "high", "unknown"}
	var snaps []HostSnapshot
	reboot := false
	for i := 0; i < 10; i++ {
		h := HostSnapshot{Name: fmt.Sprintf("h%02d", i), ZabbixID: fmt.Sprint(i), IPs: []string{fmt.Sprintf("10.0.%d.1", i%3)}}
		h.TenantID = []string{"a", "b", ""}[i%3]
		h.Packages = []inventory.Package{{Name: "openssl", Version: "3", Arch: "amd64", SourceName: "openssl", SourceVersion: "3"},
			{Name: "libssl3", Version: "3", Arch: "amd64", SourceName: "openssl", SourceVersion: "3"},
			{Name: "bash", Version: "5", Arch: "amd64", SourceName: "bash", SourceVersion: "5"},
			{Name: "bash", Version: "5", Arch: "i386", SourceName: "bash", SourceVersion: "5"},
			{Name: "legacy", Version: "1", Arch: "amd64"}}
		switch i % 4 {
		case 0: // two kernels, the older one is not booted
			h.RebootRequired = &reboot
			h.Packages = append(h.Packages,
				inventory.Package{Name: "linux-image-6.1.0-10-amd64", Version: "6.1.37-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.37-1"},
				inventory.Package{Name: "linux-image-6.1.0-18-amd64", Version: "6.1.76-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.76-1"},
				inventory.Package{Name: "linux-libc-dev", Version: "6.1.37-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.37-1"})
		case 1: // a container host: every kernel package is without effect
			h.VirtContainer = "lxc"
			h.Packages = append(h.Packages,
				inventory.Package{Name: "linux-image-6.1.0-10-amd64", Version: "6.1.37-1", Arch: "amd64", SourceName: "linux", SourceVersion: "6.1.37-1"})
		}
		if i%2 == 0 {
			for c := 0; c < 3; c++ {
				d := fmt.Sprintf("sha256:%064d", (i+c)%4)
				h.Containers = append(h.Containers, inventory.Container{Name: fmt.Sprintf("c%d-%d", i, c), ImageRef: fmt.Sprintf("reg.example/team/app%d:1", (i+c)%4),
					ImageDigest: d, ScanRef: fmt.Sprintf("reg.example/team/app%d@%s", (i+c)%4, d), State: "running", ComposeProject: "p"})
			}
			h.Containers = append(h.Containers, inventory.Container{Name: "unscanned", ImageRef: "x:1", ImageDigest: "sha256:" + fmt.Sprintf("%064d", 9), State: "running"})
			h.ContainersKnown = true
		}
		snaps = append(snaps, h)
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for _, h := range snaps {
		var fs []Finding
		add := func(pkg, ver, src, srcver, id string) {
			// the attack fields and the title belong to the CVE, as Trivy reports them; the severity may differ per package
			var cve int
			_, _ = fmt.Sscanf(id, "CVE-2026-%d", &cve)
			f := Finding{Pkg: pkg, Installed: ver, SourceName: src, SourceVersion: srcver, VulnID: id, Severity: sevs[r.Intn(len(sevs))],
				Status: "affected", Title: "title " + id, URL: "https://x/" + id, AttackVector: vecs[(cve*7)%len(vecs)], PrivRequired: privs[(cve*3)%len(privs)],
				UserInteraction: "none", Impact: imps[(cve*5)%len(imps)], RemoteUnauth: cve%4 == 0}
			if r.Intn(3) == 0 {
				f.FixedVersion = ver + "+fix"
			}
			fs = append(fs, f)
		}
		for c := 0; c < 25; c++ {
			id := fmt.Sprintf("CVE-2026-%04d", c)
			add("openssl", "3", "openssl", "3", id) // the same CVE for both binaries: one group, two rows
			if c%2 == 0 {
				add("libssl3", "3", "openssl", "3", id)
			}
			if c%3 == 0 {
				add("bash", "5", "bash", "5", id)
			}
			if c%5 == 0 { // no source known: its own group
				add("legacy", "1", "", "", id)
			}
		}
		for c := 0; c < 6; c++ {
			id := fmt.Sprintf("CVE-2026-9%03d", c)
			add("linux-image-6.1.0-10-amd64", "6.1.37-1", "linux", "6.1.37-1", id)
			if c%2 == 1 {
				add("linux-libc-dev", "6.1.37-1", "linux", "6.1.37-1", id) // a user-space binary keeps the group tier
			}
			if c%2 == 0 {
				add("linux-image-6.1.0-18-amd64", "6.1.76-1", "linux", "6.1.76-1", id)
			}
		}
		if err := s.SaveScan(ctx, h.Name, "in", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	for d := 0; d < 4; d++ {
		var fs []Finding
		for c := 0; c < 20; c++ {
			fs = append(fs, Finding{Pkg: fmt.Sprintf("lib%d", c%7), Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", c*(d+1)%30), Severity: sevs[r.Intn(len(sevs))],
				Status: "affected", Title: "img", AttackVector: vecs[r.Intn(len(vecs))], PrivRequired: privs[r.Intn(len(privs))], Impact: imps[r.Intn(len(imps))],
				RemoteUnauth: r.Intn(4) == 0, FixedVersion: []string{"", "2"}[r.Intn(2)]})
		}
		dg := fmt.Sprintf("sha256:%064d", d)
		if err := s.SaveImageScan(ctx, dg, fmt.Sprintf("reg.example/team/app%d@%s", d, dg), "db", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	// assessments: active, expired (state not_affected, then time moves), investigating; on hosts and images
	for _, in := range []AssessInput{
		{Host: "h00", VulnID: "CVE-2026-0000", State: AssessNotAffected, Justification: Justifications[0], Note: "n"},
		{Host: "h03", VulnID: "CVE-2026-0002", State: AssessNotAffected, Justification: Justifications[0], Note: "n"},
		{Host: "h04", VulnID: "CVE-2026-9000", State: AssessNotAffected, Justification: Justifications[0], Note: "kernel"},
		{Host: "h01", VulnID: "CVE-2026-0004", State: AssessInvestigating},
		{Host: "h02", VulnID: "CVE-2026-0006", State: AssessNotAffected, Justification: Justifications[0], Note: "n", ExpiryDays: 1},
		{Host: "h02", Image: "reg.example/team/app2", VulnID: "CVE-2026-0000", State: AssessNotAffected, Justification: Justifications[0], Note: "img"},
		{Host: "h04", Image: "reg.example/team/app1", VulnID: "CVE-2026-0002", State: AssessInvestigating},
	} {
		if _, err := s.AssessScoped(ctx, AllScope, "t@x", in); err != nil {
			t.Logf("assess %+v: %v (skipped)", in, err) // a CVE the random data did not produce
		}
	}
	// every finding of the package "legacy" of h00 is assessed: the package is not vulnerable any more
	for _, id := range []string{"CVE-2026-0000", "CVE-2026-0005", "CVE-2026-0010", "CVE-2026-0015", "CVE-2026-0020"} {
		if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h00", VulnID: id, State: AssessNotAffected, Justification: Justifications[0], Note: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	// h02's one-day assessment has expired by the time of the reads
	now := time.Now().Add(48 * time.Hour)
	s.SetClock(func() time.Time { return now })
	return s
}

func normalizeList(l CombinedList) CombinedList {
	if len(l.Findings) == 0 {
		l.Findings = nil
	}
	if len(l.Assessed) == 0 {
		l.Assessed = nil
	}
	for _, rs := range [][]ListedFinding{l.Findings, l.Assessed} {
		for i := range rs {
			if len(rs[i].Binaries) == 0 {
				rs[i].Binaries = nil
			}
		}
	}
	return l
}

// The fast path of ListCombinedScoped returns what the straightforward one does.
func TestListCombinedFastEqualsSlow(t *testing.T) {
	if !runInOwnProcess(t) {
		return
	}
	defer func(c int) { compactCap = c }(compactCap)
	for _, c := range []int{20000, 2} { // the one-pass search and its SQL fallback
		compactCap = c
		t.Run(fmt.Sprint("cap", c), listCombinedFastEqualsSlow)
	}
}

func listCombinedFastEqualsSlow(t *testing.T) {
	s := perfWorld(t)
	ctx := context.Background()
	filters := []CombinedFilter{
		{},
		{FindingFilter: FindingFilter{Host: "h00"}},
		{FindingFilter: FindingFilter{Host: "h02"}},
		{FindingFilter: FindingFilter{Severity: "CRITICAL"}},
		{FindingFilter: FindingFilter{Severity: "LOW"}},
		{FindingFilter: FindingFilter{Vector: "network"}},
		{FindingFilter: FindingFilter{Vector: "network", HideUnknown: true}},
		{FindingFilter: FindingFilter{Vector: "local"}},
		{FindingFilter: FindingFilter{Vector: "adjacent", Impact: "dos"}},
		{FindingFilter: FindingFilter{Vector: "physical", RemoteUnauth: true}},
		{FindingFilter: FindingFilter{Impact: "code-exec"}},
		{FindingFilter: FindingFilter{Impact: "dos", HideUnknown: true}},
		{FindingFilter: FindingFilter{RemoteUnauth: true}},
		{FindingFilter: FindingFilter{RemoteUnauth: true, HideUnknown: true}},
		{FindingFilter: FindingFilter{Query: "openssl"}},
		{FindingFilter: FindingFilter{Query: "libssl"}},
		{FindingFilter: FindingFilter{Query: "linux"}},
		{FindingFilter: FindingFilter{Query: "CVE-2026-00"}},
		{FindingFilter: FindingFilter{Query: "lib1"}},
		{FindingFilter: FindingFilter{Query: "100%_"}},
		{FindingFilter: FindingFilter{Hosts: []string{"h00", "h01", "h04"}}},
		{FindingFilter: FindingFilter{Hosts: []string{}}},
		{FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}},
		{FindingFilter: FindingFilter{Kernel: KernelOnlyActive}},
		{FindingFilter: FindingFilter{Kernel: KernelOnlyInactive, Host: "h00"}},
		{Priority: TierNow}, {Priority: TierSoon}, {Priority: TierPlan},
		{Fix: FixAvailable}, {Fix: FixNone},
		{Priority: TierPlan, Fix: FixNone},
		{Location: LocHost}, {Location: LocContainer},
		{Location: LocContainer, Priority: TierNow},
		{Location: LocContainer, FindingFilter: FindingFilter{Host: "h02", Query: "lib"}},
		{Location: LocHost, FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}},
		{FindingFilter: FindingFilter{Severity: "HIGH", Vector: "network", Impact: "code-exec", RemoteUnauth: true}, Fix: FixAvailable, Priority: TierNow},
	}
	scopes := []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("a", "b"), TenantScope("none")}
	clocks, limits := []time.Time{time.Now(), time.Now().Add(48 * time.Hour)}, []int{1000, 5}
	if raceEnabled { // under the race detector: a sample
		clocks = clocks[1:]
		if compactCap < 100 { // the SQL fallback; the one-pass run covers all scopes and limits
			scopes, limits = scopes[:2], limits[:1]
		}
	}
	checked, nonEmpty := 0, 0
	for _, now := range clocks {
		s.SetClock(func() time.Time { return now })
		for _, sc := range scopes {
			for _, f := range filters {
				for _, limit := range limits {
					want, err := s.listCombinedSlow(ctx, sc, f, limit)
					if err != nil {
						t.Fatal(err)
					}
					got, err := s.ListCombinedScoped(ctx, sc, f, limit)
					if err != nil {
						t.Fatal(err)
					}
					want, got = normalizeList(want), normalizeList(got)
					checked++
					if want.Total > 0 || len(want.Assessed) > 0 {
						nonEmpty++
					}
					if !reflect.DeepEqual(want, got) {
						t.Errorf("scope %v filter %+v limit %d:\nfast: total=%d fix=%+v counts=%v unk=%d/%d assessed=%d rows=%d\nslow: total=%d fix=%+v counts=%v unk=%d/%d assessed=%d rows=%d",
							sc, f, limit, got.Total, got.FixCounts, got.Counts, got.UnknownVector, got.UnknownImpact, len(got.Assessed), len(got.Findings),
							want.Total, want.FixCounts, want.Counts, want.UnknownVector, want.UnknownImpact, len(want.Assessed), len(want.Findings))
						diffRows(t, want.Findings, got.Findings)
						diffRows(t, want.Assessed, got.Assessed)
					}
				}
			}
		}
	}
	s.SetClock(time.Now)
	if l, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{FindingFilter: FindingFilter{Kernel: KernelOnlyInactive}}, 1000); err != nil || l.Total == 0 {
		t.Errorf("the world has no inactive kernel group: %+v %v", l.Counts, err)
	}
	if l, err := s.ListCombinedScoped(ctx, AllScope, CombinedFilter{Location: LocContainer}, 1000); err != nil || l.Total == 0 || len(l.Assessed) == 0 {
		t.Errorf("the world has no container rows or no assessed container row: total %d assessed %d %v", l.Total, len(l.Assessed), err)
	}
	if nonEmpty < checked/3 {
		t.Errorf("only %d of %d comparisons had data", nonEmpty, checked)
	}
}

func diffRows(t *testing.T, want, got []ListedFinding) {
	t.Helper()
	for i := 0; i < len(want) || i < len(got); i++ {
		switch {
		case i >= len(got):
			t.Logf("  missing row %d: %s %s %s %s", i, want[i].Host, want[i].Container, want[i].Pkg, want[i].VulnID)
			return
		case i >= len(want):
			t.Logf("  extra row %d: %s %s %s %s", i, got[i].Host, got[i].Container, got[i].Pkg, got[i].VulnID)
			return
		case !reflect.DeepEqual(want[i], got[i]):
			t.Logf("  row %d differs:\n   want %+v\n   got  %+v", i, want[i], got[i])
			return
		}
	}
}

// finding_groups is what grouping the findings gives, also after a re-scan, a
// pruned host and advisory findings.
func TestFindingGroupsEqualGrouping(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	check := func(when string) {
		t.Helper()
		groups, err := s.hostGroups(ctx, FindingFilter{scope: AllScope})
		if err != nil {
			t.Fatal(err)
		}
		rows, err := queryAll(ctx, s.db, `SELECT `+groupCols+` FROM finding_groups g`, scanGroupRow)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != len(groups) {
			t.Fatalf("%s: %d group rows, %d groups", when, len(rows), len(groups))
		}
		want := map[groupKey]Finding{}
		for _, g := range groups {
			k := groupKey{g.Host, g.Ecosystem, g.VulnID, g.SourceName, g.SourceVersion}
			if g.SourceName == "" {
				k.src, k.ver = g.Pkg, g.Installed
			}
			g.Assessment, g.KernelInactive, g.KernelContainer = nil, false, false
			want[k] = g
		}
		for _, r := range rows {
			k := groupKey{r.Host, r.Ecosystem, r.VulnID, r.gs, r.gv}
			w, ok := want[k]
			if !ok {
				t.Fatalf("%s: unexpected group %v", when, k)
			}
			if !reflect.DeepEqual(w, r.Finding) {
				t.Fatalf("%s: group %v differs:\n want %+v\n got  %+v", when, k, w, r.Finding)
			}
		}
	}
	check("fresh")
	// a re-scan of one host with fewer findings
	if err := s.SaveScan(ctx, "h00", "in2", "db", []Finding{{Pkg: "bash", Installed: "5", SourceName: "bash", SourceVersion: "5", VulnID: "CVE-2026-0001", Severity: "LOW", Status: "affected", Title: "t"}}); err != nil {
		t.Fatal(err)
	}
	check("rescan")
	// the host goes away
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{{Name: "h01", ZabbixID: "1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	check("pruned")
	var hosts []string
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM finding_groups`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		_ = rows.Scan(&h)
		hosts = append(hosts, h)
	}
	if !slices.Equal(hosts, []string{"h01"}) {
		t.Errorf("groups of %v after prune", hosts)
	}
}

// The counts of the host list and the overview, read from the summary tables,
// are what the grouping queries over the findings give.
func TestSummaryCountsEqualGrouping(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	for _, now := range []time.Time{time.Now(), time.Now().Add(48 * time.Hour)} {
		s.SetClock(func() time.Time { return now })
		for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("b"), TenantScope("zz")} {
			got, err := s.hostGroupCounts(ctx, sc)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string]*groupCounts{}
			rows, err := s.db.QueryContext(ctx, `SELECT host, sevrank, COUNT(*), COALESCE(SUM(fixed=''),0) FROM (`+groupedSQL+`) WHERE `+hostScopeSQL("host", "?2")+` GROUP BY host, sevrank`, s.nowStr(), sc.json())
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var h string
				var rank, n, nofix int
				if err := rows.Scan(&h, &rank, &n, &nofix); err != nil {
					t.Fatal(err)
				}
				if want[h] == nil {
					want[h] = &groupCounts{}
				}
				want[h][rank].n, want[h][rank].nofix = n, nofix
			}
			_ = rows.Close()
			if !reflect.DeepEqual(want, got) {
				t.Errorf("scope %v at %s: group counts differ:\nwant %v\ngot  %v", sc, now.Format(time.DateTime), want, got)
			}
			// the overview packages: the per-package lookup the summary replaced
			var packages, vuln, remote int
			prows, err := s.db.QueryContext(ctx, `SELECT COUNT(*),
  COALESCE(SUM(EXISTS(SELECT 1 FROM findings WHERE findings.host=p.host AND findings.pkg=p.name AND findings.ecosystem='deb' AND NOT `+activeNotAffected1+`)),0),
  COALESCE(SUM(EXISTS(SELECT 1 FROM findings WHERE findings.host=p.host AND findings.pkg=p.name AND findings.ecosystem='deb' AND findings.remote_unauth=1 AND NOT `+activeNotAffected1+`)),0)
FROM packages p WHERE `+hostScopeSQL("p.host", "?2"), s.nowStr(), sc.json())
			if err != nil {
				t.Fatal(err)
			}
			for prows.Next() {
				if err := prows.Scan(&packages, &vuln, &remote); err != nil {
					t.Fatal(err)
				}
			}
			_ = prows.Close()
			o, err := s.OverviewScoped(ctx, sc)
			if err != nil {
				t.Fatal(err)
			}
			if o.Packages != packages || o.PackagesVulnerable != vuln || o.PackagesVulnerableRemote != remote {
				t.Errorf("scope %v at %s: overview packages %d/%d/%d, lookup %d/%d/%d", sc, now.Format(time.DateTime),
					o.Packages, o.PackagesVulnerable, o.PackagesVulnerableRemote, packages, vuln, remote)
			}
		}
	}
}
