package store

import (
	"context"
	"database/sql"
	"reflect"
	"testing"
)

func TestImageFindingsByHostEqualsDigestCounts(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	read := func(q, scope string) map[string]int {
		rs, err := queryAll(ctx, s.db, q, func(r *sql.Rows, v *[2]any) error { return r.Scan(&v[0], &v[1]) }, scope)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]int{}
		for _, r := range rs {
			m[r[0].(string)] = int(r[1].(int64))
		}
		return m
	}
	total := 0
	for _, sc := range []Scope{AllScope, TenantScope("a"), TenantScope("a", "b"), TenantScope("b")} {
		got, want := read(imageFindingsByHostSQL, sc.json()), read(imageFindingsByHostOld, sc.json())
		if !reflect.DeepEqual(got, want) {
			t.Errorf("scope %s: from image_summary %v, from digest_counts %v", sc.json(), got, want)
		}
		for _, n := range got {
			total += n
		}
	}
	if total == 0 {
		t.Fatal("the world has no image finding on a host: the test checks nothing")
	}
}

// The "now" count of a container (stored tier rank) equals the count by the priority rule row by row.
func TestContainerNowCountEqualsPriorityRule(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0003", DateAdded: "2024-01-01"}, {CVE: "CVE-2026-0007", DateAdded: "2024-01-01"}}, "2024-01-01"); err != nil {
		t.Fatal(err)
	}
	hosts, err := s.ListHostNamesScoped(ctx, AllScope)
	if err != nil {
		t.Fatal(err)
	}
	var seen, now int
	for _, h := range hosts {
		views, err := s.containerViews(ctx, h.Name)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range views {
			if v.Scan != ImageScanned || v.AssessedTotal != 0 {
				continue
			}
			type row struct {
				sev, av, pr, imp string
				fix, kev         bool
			}
			rows, err := queryAll(ctx, s.db, `SELECT severity,attack_vector,priv_required,impact,fixed_version<>'',kev FROM image_findings WHERE digest=?`,
				func(r *sql.Rows, x *row) error { return r.Scan(&x.sev, &x.av, &x.pr, &x.imp, &x.fix, &x.kev) }, v.ImageDigest)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			for _, r := range rows {
				if PriorityFix(r.sev, r.av, r.pr, r.imp, r.fix, r.kev) == TierNow {
					want++
				}
			}
			if v.Now != want {
				t.Errorf("%s %s: now %d, by the rule %d", h.Name, v.Name, v.Now, want)
			}
			seen++
			now += want
		}
	}
	if seen == 0 || now == 0 {
		t.Fatalf("the world has %d containers with %d now findings: the test checks nothing", seen, now)
	}
}

// The findings badge of the host header (counted from image_summary) equals the open findings of
// the findings tab (counted row by row), also with an image assessment that takes findings out.
func TestHostTabFindingsEqualsOpenSummary(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	hosts, err := s.ListHostNamesScoped(ctx, AllScope)
	if err != nil || len(hosts) == 0 {
		t.Fatal(err)
	}
	var ctr int
	for _, h := range hosts {
		tabs, err := s.HostTabsScoped(ctx, AllScope, h.Name)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := s.HostFindingSummaryScoped(ctx, AllScope, h.Name, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tabs.Findings != sum.Open {
			t.Errorf("%s: tab badge %d, open findings %d", h.Name, tabs.Findings, sum.Open)
		}
		ctr += sum.ContainerOpen
		var src int
		for _, c := range sum.Sources {
			src += c.Open
		}
		if src != sum.Open {
			t.Errorf("%s: sources add up to %d, open %d", h.Name, src, sum.Open)
		}
	}
	if ctr == 0 {
		t.Fatal("the world has no container finding: the test checks nothing")
	}
}

// the former query, from digest_counts: the oracle of imageFindingsByHostSQL
var imageFindingsByHostOld = `
SELECT e.host, SUM(d.n * e.m) FROM (
  SELECT host, image_digest AS dg, COUNT(*) AS m FROM containers
  WHERE scan_ref <> '' AND ` + hostScopeSQL("host", "?1") + ` GROUP BY host, image_digest) e
JOIN digest_counts d ON d.digest = e.dg GROUP BY e.host`
