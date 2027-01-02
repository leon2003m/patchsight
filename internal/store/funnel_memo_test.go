package store

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"
)

// The sorts "vex" and "status" with a search text give the rows of the straightforward path, with the keys read
// with the compact rows (a small result) and with the key classes (a large one).
func TestSearchVexStatusSortRows(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := perfWorld(t)
	vendorWorld(t, s)
	ctx := context.Background()
	// several statuses, also none: the fixture has only "affected"
	for _, h := range []string{"h03", "h05"} {
		var fs []Finding
		for i, st := range []string{"", "unknown", "affected", "will_not_fix", "fixed", "end_of_life"} {
			for _, p := range [][2]string{{"openssl", "3"}, {"bash", "5"}} {
				f := df(fmt.Sprintf("CVE-2027-%04d", i*2+len(p[0])%2), p[0], p[0], p[1], "")
				f.Status = st
				fs = append(fs, f)
			}
		}
		if err := s.SaveScan(ctx, h, "h", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	defer func(c int) { compactCap = c }(compactCap)
	for _, q := range []string{"lib", "openssl", "CVE-202"} {
		f := CombinedFilter{FindingFilter: FindingFilter{Query: q}}
		base, err := s.listCombinedSlow(ctx, AllScope, f, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		vexRank := vexRankFn(t, s, base.Findings)
		for _, cp := range []int{20000, 0} {
			compactCap = cp
			for _, srt := range []string{SortVex, SortStatus} {
				for _, desc := range []bool{false, true} {
					for _, pg := range [][2]int{{0, 7}, {7, 7}, {0, 1000}} {
						pf := f
						pf.Sort, pf.Desc = srt, desc
						got, err := s.ListCombinedPage(ctx, AllScope, pf, pg[0], pg[1])
						if err != nil {
							t.Fatal(err)
						}
						want := expectedPage(base.Findings, vexRank, srt, desc, pg[0], pg[1])
						if g, w := fmt.Sprint(keysOf(got.Findings)), fmt.Sprint(keysOf(want)); g != w {
							t.Fatalf("q %q cap %d sort %q desc %v page %v:\n got  %s\n want %s", q, cp, srt, desc, pg, g, w)
						}
					}
				}
			}
		}
	}
}

// The kept funnel of a search equals the computed one, and a commit or an expired assessment drops it.
func TestFunnelKeptForSearch(t *testing.T) {
	if !runInOwnProcess(t) { // changes package-level switches or hooks: runs in its own process
		return
	}
	s := cveWorld(t)
	ctx := context.Background()
	now := time.Now()
	s.SetClock(func() time.Time { return now })
	defer func() { useFunnelMemo = true }()
	f := CombinedFilter{FindingFilter: FindingFilter{Query: "lib"}, Park: true}
	key := func() string {
		kf := funnelFilter(f)
		kf.scope = AllScope
		kf.setPark(s)
		return s.funnelMemoKey(AllScope, kf, FunnelPages{})
	}
	kept := func() bool {
		_, hit, _, _ := s.keptFunnel(ctx, key())
		return hit
	}
	check := func(step string) {
		t.Helper()
		if kept() {
			t.Fatalf("%s: the funnel is still kept", step)
		}
		useFunnelMemo = false
		want, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5})
		useFunnelMemo = true
		if err != nil {
			t.Fatal(err)
		}
		for run := 0; run < 2; run++ {
			got, err := s.ListCVEPage(ctx, AllScope, f, CVESpec{Limit: 5})
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Funnel, want.Funnel) {
				t.Fatalf("%s, run %d: the funnel differs:\n kept     %+v\n computed %+v", step, run, got.Funnel, want.Funnel)
			}
		}
		if !kept() {
			t.Fatalf("%s: the funnel was not kept", step)
		}
	}
	check("first read")
	var vuln string
	if err := s.db.QueryRow(`SELECT vuln_id FROM finding_groups WHERE host='h02' AND ecosystem='os' AND fixed_version<>'' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h02", VulnID: vuln, State: AssessNotAffected, Justification: "component_not_present", Note: "n"}); err != nil {
		t.Fatal(err)
	}
	check("after an assessment")
	now = now.Add(2 * DefaultAssessExpiry)
	check("after the assessment expired")
}
