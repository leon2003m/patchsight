//go:build scalebench

package web

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

var histTotalRE = regexp.MustCompile(`(Package changes|Findings opened and closed|Containers and host events) \((\d+)\)`)

// scaleBenchHostHistory times the History tab of the biggest host (the one with
// the most finding lives) over the whole recorded range through the HTTP
// handler: every sort key of the three tables, both directions, page 1 and the
// last page, plus the Host x CVE answer (store read and the CVE page).
func scaleBenchHostHistory(t *testing.T, st *store.Store, say func(string, ...any), runs int, get func(string) (int, []byte, time.Duration)) {
	ctx := context.Background()
	tg, err := st.HistoryBenchTargets(ctx)
	if err != nil || tg.Since == 0 || tg.Host == "" {
		return
	}
	from := time.Unix(tg.Since, 0).UTC().Format("2006-01-02")
	to := time.Now().UTC().Format("2006-01-02")
	base := "/hosts/" + tg.Host + "/history?from=" + from + "&to=" + to
	say("")
	say("Host history tab (biggest host `%s`, %s to %s, as a viewer, HTTP handler)", tg.Host, from, to)
	say("| case | status | KB | p50 ms | p95 ms | max ms |")
	say("|---|---|---|---|---|---|")
	worst := time.Duration(0)
	run := func(name, path string) []byte {
		get(path) // warm-up
		var ds []time.Duration
		var code int
		var body []byte
		for i := 0; i < max(runs, 7); i++ {
			var d time.Duration
			code, body, d = get(path)
			ds = append(ds, d)
		}
		say("| %s | %d | %d | %s | %s | %s |", name, code, len(body)/1024, ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
		worst = max(worst, pct(ds, 0.95))
		if code != 200 && !(code == 404 && strings.Contains(name, "CVE page")) {
			t.Errorf("%s: status %d", name, code)
		}
		return body
	}
	first := run("default order, page 1", base)
	totals := map[string]int{}
	for _, m := range histTotalRE.FindAllStringSubmatch(string(first), -1) {
		totals[m[1]], _ = strconv.Atoi(m[2])
	}
	tables := []struct {
		pre, label string
		spec       listSpec
	}{
		{histPrefPkg, "Package changes", histPkgSpec("/x")},
		{histPrefFind, "Findings opened and closed", histFindSpec("/x")},
		{histPrefEv, "Containers and host events", histEventSpec("/x")},
	}
	for _, tb := range tables {
		per := 50
		last := max((totals[tb.label]+per-1)/per, 1)
		for _, c := range tb.spec.Cols {
			for _, dir := range []string{"asc", "desc"} {
				q := base + "&" + tb.pre + "sort=" + c.Key + "&" + tb.pre + "dir=" + dir
				run(fmt.Sprintf("%s sort %s %s, page 1 (of %d)", tb.label, c.Key, dir, last), q)
				if last > 1 {
					run(fmt.Sprintf("%s sort %s %s, last page %d", tb.label, c.Key, dir, last), q+"&"+tb.pre+"page="+strconv.Itoa(last))
				}
			}
		}
		run(fmt.Sprintf("%s, 500 per page, page 1", tb.label), base+"&"+tb.pre+"per=500")
	}
	say("")
	say("Rows in range: %d package changes, %d finding events, %d container and host events. Worst p95 of the History tab cases: %s ms (target under 200)",
		totals["Package changes"], totals["Findings opened and closed"], totals["Containers and host events"], ms(worst))
	// Host x CVE: the store read for the widest host and image CVE, and the CVE page
	for _, vuln := range []string{tg.Vuln, tg.ImageVuln} {
		if vuln == "" {
			continue
		}
		var ds []time.Duration
		var a *store.HistHostCVE
		for i := 0; i < max(runs, 15)+1; i++ {
			t0 := time.Now()
			a, err = st.HistoryHostCVE(ctx, store.AllScope, tg.Host, vuln)
			if err != nil {
				t.Errorf("HistoryHostCVE: %v", err)
				break
			}
			if i > 0 {
				ds = append(ds, time.Since(t0))
			}
		}
		if len(ds) > 0 {
			say("Host x CVE answer (store.HistoryHostCVE, `%s` on `%s`, %d lives, verdict %s): p50 %s ms, p95 %s ms, max %s ms", vuln, tg.Host, len(a.Lives), a.Verdict,
				ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
		}
	}
	say("")
	say("| case | status | KB | p50 ms | p95 ms | max ms |")
	say("|---|---|---|---|---|---|")
	run("Host x CVE on the CVE page (widest CVE of the host)", "/hosts/"+tg.Host+"/assess?cve="+tg.Vuln)
}

// scaleBenchFleetHistory times the fleet history pages (weekly changes and trends,
// step H9) through the HTTP handler as a global admin and as a user of one tenant:
// several weeks of the recorded range, every sort key of every table in both
// directions, 500 per page, and every trend range. Targets: weekly main table
// under 40 ms, package table under 120 ms, trends under 30 ms, all under 200 ms p95.
func scaleBenchFleetHistory(t *testing.T, st *store.Store, say func(string, ...any), runs int, get func(string, http.Header) (int, int, time.Duration)) {
	tg, err := st.HistoryBenchTargets(context.Background())
	if err != nil || tg.Since == 0 {
		return
	}
	roles := []struct {
		name string
		hdr  http.Header
	}{{"admin", hdr("a@x", "patchsight-admin")}, {"tenant", hdr("t@x", "pw-ta-viewer")}}
	now := time.Now().UTC()
	wk := func(f float64) string {
		return time.Unix(tg.Since+int64(float64(now.Unix()-tg.Since)*f), 0).UTC().Format("2006-01-02")
	}
	type fc struct{ name, path string }
	var cases []fc
	for _, w := range []struct {
		n string
		f float64
	}{{"early", 0.1}, {"mid", 0.5}, {"late", 0.9}, {"latest", 0.999}} {
		cases = append(cases, fc{"changes week " + w.n, "/history/changes?week=" + wk(w.f)})
	}
	mid := wk(0.5)
	for _, c := range histWeekHostsSpec().Cols {
		for _, dir := range []string{"asc", "desc"} {
			cases = append(cases, fc{"changes hosts sort " + c.Key + " " + dir, "/history/changes?week=" + mid + "&h_sort=" + c.Key + "&h_dir=" + dir})
		}
	}
	for _, c := range histWeekPkgsSpec().Cols {
		for _, dir := range []string{"asc", "desc"} {
			cases = append(cases, fc{"changes packages sort " + c.Key + " " + dir, "/history/changes?week=" + mid + "&k_sort=" + c.Key + "&k_dir=" + dir})
		}
	}
	cases = append(cases, fc{"changes packages 500 per page, page 2", "/history/changes?week=" + mid + "&k_per=500&k_page=2"},
		fc{"changes hosts 500 per page", "/history/changes?week=" + mid + "&h_per=500"})
	for _, r := range histTrendRanges {
		cases = append(cases, fc{"trends range " + r.Key, "/history/trends?range=" + r.Key})
	}
	for _, c := range histTrendSpec.Cols {
		for _, dir := range []string{"asc", "desc"} {
			cases = append(cases, fc{"trends sort " + c.Key + " " + dir, "/history/trends?range=all&sort=" + c.Key + "&dir=" + dir})
		}
	}
	// store reads alone, to see where the page time goes
	say("")
	say("Fleet history store reads (admin scope; tenant scope in brackets)")
	midT := tg.Since + (time.Now().Unix()-tg.Since)/2
	ws := store.HistWeekStart(midT)
	for name, f := range map[string]func(sc store.Scope) error{
		"HistoryWeek (main table)": func(sc store.Scope) error { _, err := st.HistoryWeek(context.Background(), sc, ws); return err },
		"HistoryWeekPackages": func(sc store.Scope) error {
			_, err := st.HistoryWeekPackages(context.Background(), sc, ws, store.HistList{Limit: 50})
			return err
		},
		"HistoryTrends all": func(sc store.Scope) error {
			_, err := st.HistoryTrends(context.Background(), sc, 0, time.Now().Add(24*time.Hour).Unix())
			return err
		},
		"HistoryTrends 90d": func(sc store.Scope) error {
			_, err := st.HistoryTrends(context.Background(), sc, time.Now().Unix()-90*86400, time.Now().Add(24*time.Hour).Unix())
			return err
		},
	} {
		var out []string
		for _, sc := range []store.Scope{store.AllScope, store.TenantScope("tenant-a")} {
			_ = f(sc)
			var ds []time.Duration
			for i := 0; i < 11; i++ {
				t0 := time.Now()
				if err := f(sc); err != nil {
					t.Errorf("%s: %v", name, err)
				}
				ds = append(ds, time.Since(t0))
			}
			out = append(out, ms(pct(ds, 0.95)))
		}
		say("%s: p95 %s ms (%s)", name, out[0], out[1])
	}
	say("")
	say("Fleet history pages (weekly changes, trends; HTTP handler)")
	say("| case | role | status | KB | p50 ms | p95 ms | max ms |")
	say("|---|---|---|---|---|---|---|")
	worst := map[string]time.Duration{}
	for _, c := range cases {
		for _, ro := range roles {
			get(c.path, ro.hdr) // warm-up
			var ds []time.Duration
			code, size := 0, 0
			for i := 0; i < max(runs, 7); i++ {
				var d time.Duration
				code, size, d = get(c.path, ro.hdr)
				ds = append(ds, d)
			}
			say("| %s | %s | %d | %d | %s | %s | %s |", c.name, ro.name, code, size/1024, ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
			kind := strings.Fields(c.name)[0] + " " + ro.name
			if strings.Contains(c.name, "packages") {
				kind = "changes packages " + ro.name
			}
			worst[kind] = max(worst[kind], pct(ds, 0.95))
			if code != 200 {
				t.Errorf("%s as %s: status %d", c.name, ro.name, code)
			}
		}
	}
	say("")
	for _, k := range []string{"changes admin", "changes tenant", "changes packages admin", "changes packages tenant", "trends admin", "trends tenant"} {
		say("Worst p95 of the %s cases: %s ms", k, ms(worst[k]))
	}
}
