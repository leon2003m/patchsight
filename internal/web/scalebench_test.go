//go:build scalebench

package web

// Scale benchmark (make scalebench, docs/SCALE.md). It times the real HTTP
// handler against a database built by cmd/pw-scalegen, as a viewer and as an
// admin, and measures peak RSS, allocation and the write paths. It is not part
// of make check.
//
//	PW_SCALE_DB     database built by pw-scalegen (required; <db>.meta.json beside it)
//	PW_SCALE_RUNS   timed requests per case and role (default 7)
//	PW_SCALE_OUT    file the markdown result is written to (default: log only)
//	PW_SCALE_PROF   directory for one CPU profile per case (default: none)
//	PW_SCALE_DUMP   directory the last response body of every case is written to (default: none)
//	PW_SCALE_ONLY   only the pages whose name contains this text (default: all)
//	PW_SCALE_WRITES 0 skips the write-path timings (they rewrite the database)

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"patchsight/internal/proprank"
	"patchsight/internal/rollout"
	"patchsight/internal/scalegen"
	"patchsight/internal/secret"
	"patchsight/internal/semaphore"
	"patchsight/internal/store"
	"patchsight/internal/vuln"
)

func rssBytes() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseUint(f[1], 10, 64)
	return n * uint64(os.Getpagesize())
}

func fileSize(p string) int64 {
	if fi, err := os.Stat(p); err == nil {
		return fi.Size()
	}
	return 0
}

type benchCase struct{ name, path string }

func pct(d []time.Duration, p float64) time.Duration {
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	i := int(float64(len(s))*p+0.9999) - 1
	return s[max(0, min(i, len(s)-1))]
}

// benchOnly matches PW_SCALE_ONLY: "=text" is an exact page name, else a substring.
func benchOnly(only, name string) bool {
	if exact, ok := strings.CutPrefix(only, "="); ok {
		return name == exact
	}
	return strings.Contains(name, only)
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d.Microseconds())/1000) }

func TestScaleBench(t *testing.T) {
	t.Setenv(store.TestProdSQLiteEnv, "1") // needs the production WAL files / timings
	dbPath := os.Getenv("PW_SCALE_DB")
	if dbPath == "" {
		t.Skip("PW_SCALE_DB not set")
	}
	runs := 7
	if v, err := strconv.Atoi(os.Getenv("PW_SCALE_RUNS")); err == nil && v > 0 {
		runs = v
	}
	var meta scalegen.Meta
	b, err := os.ReadFile(dbPath + ".meta.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	say := func(f string, a ...any) {
		s := fmt.Sprintf(f, a...)
		out.WriteString(s + "\n")
		t.Log(s)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	st.SetAnalysisOnly(true)
	if tg, err := st.HistoryBenchTargets(context.Background()); err == nil && tg.Since > 0 {
		st.SetHistory(store.HistoryOptions{Enabled: true}) // a seeded history: the write paths run with the hooks
	}
	rp, err := store.OpenReadPool(st, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rp.Close() })
	// what the server does at start: rollups that are missing (a database from before the host rollup)
	t0r := time.Now()
	if err := st.RefreshRollups(context.Background()); err != nil {
		t.Fatal(err)
	}
	rollupBackfill := time.Since(t0r)
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(fake.Close)
	sem, err := semaphore.New(semaphore.Config{BaseURL: fake.URL, ProjectID: 1, StatusToken: secret.New("t"),
		Templates: map[string]semaphore.Template{
			"os_update":    {Alias: "alias-os-1", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost}},
			"stack_update": {Alias: "alias-stack-2", HMACSecret: secret.New("h"), AllowedVars: []string{semaphore.VarHost, semaphore.VarStack, semaphore.VarTag}},
		}, Stacks: []string{"grafana"}, HostExists: st.HostExists})
	if err != nil {
		t.Fatal(err)
	}
	runner := rollout.New(rollout.Options{Sem: sem, Enabled: false, KillSwitchPath: filepath.Join(t.TempDir(), "KILL"), MaxPerHour: 10})
	// The background ranking as in serve: requests only read the stored ranks.
	rankBG := &proprank.Refresher{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv, err := New(Options{Store: st, ReadStore: rp, Runner: runner, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), RankBackground: rankBG,
		AdminGroup: "patchsight-admin", ViewerGroup: "patchsight-viewer", Approvals: false,
		Tenants: []TenantAccess{{ID: "tenant-a", ViewerGroup: "pw-ta-viewer"}}, // the fleet history bench reads as one tenant
		VulnDB:  func() vuln.DBStatus { return vuln.DBStatus{Present: true, UpdatedAt: time.Now()} }})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	// In production the background proprank.Refresher keeps the stored proposal
	// ranks current; a request only finds them ready. Do that step first and time it.
	t0 := time.Now()
	if err := proprank.Ensure(context.Background(), st, nil, 0); err != nil {
		t.Fatal(err)
	}
	warm := time.Since(t0)
	bgCtx, bgStop := context.WithCancel(context.Background())
	t.Cleanup(bgStop)
	go rankBG.Run(bgCtx)

	say("## Scale %s: %d hosts, %d packages rows (%d distinct names), %d host findings, %d image findings (%d images, %d containers), %d CVEs, %d proposals",
		meta.Spec.Name, meta.Hosts, meta.Packages, meta.DistinctPkgs, meta.HostFindings, meta.ImageFindings, meta.Images, meta.Containers, meta.CVEs, meta.Proposals)
	say("Big host `%s` (%d findings), biggest image %d findings, common package `%s`, mid package `%s`, most common CVE `%s`",
		meta.BigHost, meta.BigHostFinds, meta.BigImageFinds, meta.CommonPkg, meta.MidPkg, meta.CommonCVE)
	say("DB file %.0f MB, WAL %.0f MB (host rollup backfill at start: %s ms)", float64(fileSize(dbPath))/1e6, float64(fileSize(dbPath+"-wal"))/1e6, ms(rollupBackfill))

	// peak RSS sampler
	var peak atomic.Uint64
	stop := make(chan struct{})
	go func() {
		for {
			if v := rssBytes(); v > peak.Load() {
				peak.Store(v)
			}
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
	defer close(stop)

	cases := []benchCase{
		{"/", "/"},
		{"/hosts", "/hosts"},
		{"/hosts/<big host>", "/hosts/" + meta.BigHost},
		{"/hosts/<typical host>", "/hosts/host0010.example.org"},
		{"/vulns (CVE view)", "/vulns"},
		{"/vulns?view=findings", "/vulns?view=findings"},
		{"/vulns?cve=<common CVE>", "/vulns?cve=" + meta.CommonCVE},
		{"/vulns?q=<common pkg>", "/vulns?q=" + meta.CommonPkg},
		{"/vulns?q=<mid pkg>", "/vulns?q=" + meta.MidPkg},
		{"/vulns?q=lib", "/vulns?q=lib"},
		{"/vulns?q=linux", "/vulns?q=linux"},
		{"/vulns?q=python", "/vulns?q=python"},
		{"/vulns?q=CVE-2024", "/vulns?q=CVE-2024"},
		{"/vulns?q=lib&view=findings", "/vulns?view=findings&q=lib"},
		{"/vulns?q=<common pkg>&view=findings", "/vulns?view=findings&q=" + meta.CommonPkg},
		{"/vulns?severity=CRITICAL", "/vulns?severity=CRITICAL"},
		{"/vulns?fix=none", "/vulns?fix=none"},
		{"/vulns?fix=available", "/vulns?fix=available"},
		{"/vulns?remote=1", "/vulns?remote=1"},
		{"/vulns?page=50", "/vulns?page=50"},
		{"/vulns?view=findings&page=50", "/vulns?view=findings&page=50"},
		{"/vulns?host=<big host>", "/vulns?host=" + meta.BigHost},
		{"/packages", "/packages"},
		{"/packages?page=100", "/packages?page=100"},
		{"/packages?page=1000", "/packages?page=1000"},
		{"/packages?q=<common pkg>", "/packages?q=" + meta.CommonPkg},
		{"/packages?sort=name&page=100", "/packages?sort=name&page=100"},
		{"/packages?sort=name&dir=desc&page=100", "/packages?sort=name&dir=desc&page=100"},
		{"/packages?sort=kind&dir=desc&page=100", "/packages?sort=kind&dir=desc&page=100"},
		{"/packages?sort=versions&page=100", "/packages?sort=versions&page=100"},
		{"/packages?sort=versions&dir=desc&page=100", "/packages?sort=versions&dir=desc&page=100"},
		{"/packages?sort=hosts&dir=asc&page=500", "/packages?sort=hosts&dir=asc&page=500"},
		{"/packages?per=500&page=100", "/packages?per=500&page=100"},
		{"/packages?q=li (2 chars)", "/packages?q=li"},
		{"/packages?q=<mid pkg>", "/packages?q=" + meta.MidPkg},
		{"/containers", "/containers"},
		{"/containers?page=20", "/containers?page=20"},
		{"/images/<biggest image>", "/images/" + meta.BigImage},
		{"/sources", "/sources"},
		{"/sources?sort=hosts&dir=desc", "/sources?sort=hosts&dir=desc"},
		{"/sources/<origin> (hosts)", "/sources/vendor3"},
		{"/sources/<origin> (packages)", "/sources/vendor3?tab=packages"},
		{"/sources/dpkg-status (packages)", "/sources/dpkg-status?tab=packages"},
		{"/proposals", "/proposals"},
		{"/proposals?page=5", "/proposals?page=5"},
		{"/proposals/<first>", "/proposals/1"},
	}
	cases = append(cases, historyBenchCases(st)...)
	roles := []struct {
		name string
		hdr  http.Header
	}{{"viewer", hdr("v@x", "patchsight-viewer")}, {"admin", hdr("a@x", "patchsight-admin")}}

	get := func(path string, hd http.Header) (int, int, time.Duration) {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "pw.test"
		for k, v := range hd {
			r.Header[k] = v
		}
		w := httptest.NewRecorder()
		t0 := time.Now()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.Len(), time.Since(t0)
	}
	flagWords := []string{"at least", "was cut", "truncat", "only the first", "not all "}

	say("")
	say("| page | role | status | KB | p50 ms | p95 ms | max ms | alloc MB/req | peak RSS MB | flags |")
	say("|---|---|---|---|---|---|---|---|---|---|")
	profDir := os.Getenv("PW_SCALE_PROF")
	only := os.Getenv("PW_SCALE_ONLY")
	for _, c := range cases {
		if only != "" && !benchOnly(only, c.name) {
			continue
		}
		for _, ro := range roles {
			get(c.path, ro.hdr) // warm up (page cache, statement cache)
			var pf *os.File
			if profDir != "" && ro.name == "viewer" {
				pf, _ = os.Create(filepath.Join(profDir, strings.NewReplacer("/", "_", "?", "_", "<", "", ">", "", " ", "", "&", "_", "=", "_").Replace(c.name)+".prof"))
				_ = pprof.StartCPUProfile(pf)
			}
			var ms0, ms1 runtime.MemStats
			runtime.ReadMemStats(&ms0)
			peak.Store(rssBytes())
			var ds []time.Duration
			code, size := 0, 0
			for i := 0; i < runs; i++ {
				var d time.Duration
				code, size, d = get(c.path, ro.hdr)
				ds = append(ds, d)
			}
			if pf != nil {
				pprof.StopCPUProfile()
				_ = pf.Close()
			}
			runtime.ReadMemStats(&ms1)
			// flags from a final body read
			r := httptest.NewRequest("GET", c.path, nil)
			r.Host = "pw.test"
			for k, v := range ro.hdr {
				r.Header[k] = v
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if dd := os.Getenv("PW_SCALE_DUMP"); dd != "" {
				_ = os.WriteFile(filepath.Join(dd, ro.name+"_"+strings.NewReplacer("/", "_", "?", "_", "<", "", ">", "", " ", "", "&", "_", "=", "_").Replace(c.name)+".html"), w.Body.Bytes(), 0o600)
			}
			low := strings.ToLower(w.Body.String())
			var fl []string
			for _, wd := range flagWords {
				if strings.Contains(low, wd) {
					fl = append(fl, strings.TrimSpace(wd))
				}
			}
			say("| %s | %s | %d | %d | %s | %s | %s | %.1f | %.0f | %s |", c.name, ro.name, code, size/1024,
				ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)),
				float64(ms1.TotalAlloc-ms0.TotalAlloc)/float64(runs)/1e6, float64(peak.Load())/1e6, strings.Join(fl, ", "))
		}
	}
	if only == "" || only == "status" || strings.Contains(only, "host") {
		// the Zabbix status poll: every host's numbers, read on the read pool
		var ds []time.Duration
		_, _ = rp.HostStatusScoped(context.Background(), store.AllScope)
		for i := 0; i < runs; i++ {
			t0 := time.Now()
			if _, err := rp.HostStatusScoped(context.Background(), store.AllScope); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(t0))
		}
		say("")
		say("Status poll (HostStatusScoped, all hosts): p50 %s ms, p95 %s ms, max %s ms", ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
		// the distinct act-now CVE and image counts of the status "fleet" object
		ds = ds[:0]
		for i := 0; i < runs; i++ {
			t0 := time.Now()
			if _, err := rp.ActNowFleetScoped(context.Background(), store.AllScope); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(t0))
		}
		say("Status fleet counts (ActNowFleetScoped): p50 %s ms, p95 %s ms, max %s ms", ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
	}
	if only == "" || only == "concurrent" {
		// several users on the heaviest page at once: wall time and peak memory
		for _, n := range []int{1, 4, 8} {
			runtime.GC()
			peak.Store(rssBytes())
			t0 := time.Now()
			done := make(chan time.Duration, n)
			for i := 0; i < n; i++ {
				go func() { _, _, d := get("/vulns", roles[0].hdr); done <- d }()
			}
			var worst time.Duration
			for i := 0; i < n; i++ {
				worst = max(worst, <-done)
			}
			say("%d concurrent /vulns requests: wall %s ms, slowest %s ms, peak RSS %.0f MB", n, ms(time.Since(t0)), ms(worst), float64(peak.Load())/1e6)
		}
	}
	if only == "" || benchOnly(only, "/proposals after an epoch bump") {
		scaleBenchProposalsAfterBump(t, st, say, runs, get, roles[0].hdr)
	}
	scaleBenchHistory(t, st, say, runs)
	scaleBenchHostHistory(t, st, say, runs, func(path string) (int, []byte, time.Duration) {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = "pw.test"
		for k, v := range roles[0].hdr {
			r.Header[k] = v
		}
		w := httptest.NewRecorder()
		t0 := time.Now()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.Bytes(), time.Since(t0)
	})
	scaleBenchFleetHistory(t, st, say, runs, get)
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	say("")
	say("Go heap in use after reads: %.0f MB, sys %.0f MB, peak RSS of the process %.0f MB", float64(m.HeapInuse)/1e6, float64(m.Sys)/1e6, float64(peak.Load())/1e6)

	if os.Getenv("PW_SCALE_WRITES") != "0" {
		say("")
		say("Write paths (single run each; the writer is one connection)")
		say("| operation | ms |")
		say("|---|---|")
		ctx := context.Background()
		timeIt := func(name string, f func() error) {
			t0 := time.Now()
			if err := f(); err != nil {
				say("| %s | ERROR %v |", name, err)
				return
			}
			say("| %s | %s |", name, ms(time.Since(t0)))
		}
		sb, err := os.ReadFile(dbPath + ".snap.json")
		if err == nil {
			var snaps []store.HostSnapshot
			if err := json.Unmarshal(sb, &snaps); err == nil {
				timeIt(fmt.Sprintf("inventory refresh: ReplaceSnapshot, %d hosts / %d package rows", len(snaps), meta.Packages), func() error { return st.ReplaceSnapshot(ctx, snaps) })
				timeIt("SyncProposals, all hosts (proposal rebuild)", func() error {
					for _, s := range snaps {
						if err := st.SyncProposals(ctx, s.Name, ""); err != nil {
							return err
						}
					}
					return nil
				})
			}
		} else {
			say("(no %s.snap.json: snapshot write path skipped)", dbPath)
		}
		timeIt("proposal ranks: Ensure after the refresh (background Refresher, off the request path)", func() error {
			return proprank.Ensure(ctx, st, nil, 0)
		})
		say("| proposal ranks: first Ensure at start (all open proposals, backfill) | %s |", ms(warm))
		timeIt(fmt.Sprintf("scan import: SaveScan of the big host (%d findings)", len(meta.BigHostScan)), func() error {
			return st.SaveScan(ctx, meta.BigHost, "again", "db1", meta.BigHostScan)
		})
		timeIt(fmt.Sprintf("SyncProposals, big host"), func() error { return st.SyncProposals(ctx, meta.BigHost, "") })
		timeIt(fmt.Sprintf("image scan import: SaveImageScan of the biggest image (%d findings)", len(meta.BigImageScan)), func() error {
			return st.SaveImageScan(ctx, meta.BigImage, "r@"+meta.BigImage, "db1", 0, meta.BigImageScan)
		})
		timeIt("PruneScans", func() error { return st.PruneScans(ctx) })
		timeIt("PruneImages", func() error { return st.PruneImages(ctx) })
		say("DB file after writes %.0f MB, WAL %.0f MB, peak RSS %.0f MB", float64(fileSize(dbPath))/1e6, float64(fileSize(dbPath+"-wal"))/1e6, float64(peak.Load())/1e6)
	}
	if p := os.Getenv("PW_SCALE_OUT"); p != "" {
		if err := os.WriteFile(p, []byte(out.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// scaleBenchHistory reports the size of every table (largest first), and, when
// the database has patch history (pw-scalegen -history), the date-D reads of the
// history pages' store functions and VerifyHistory.
func scaleBenchHistory(t *testing.T, st *store.Store, say func(string, ...any), runs int) {
	ctx := context.Background()
	sizes, err := st.TableSizes(ctx, nil)
	if err != nil {
		say("table sizes: ERROR %v", err)
		return
	}
	sort.Slice(sizes, func(i, j int) bool { return sizes[i].Bytes > sizes[j].Bytes })
	say("")
	say("Size per table with indexes (largest 15)")
	say("| table | rows | MB |")
	say("|---|---|---|")
	for _, s := range sizes[:min(15, len(sizes))] {
		say("| %s | %d | %.1f |", s.Name, s.Rows, float64(s.Bytes)/(1<<20))
	}
	tg, err := st.HistoryBenchTargets(ctx)
	if err != nil || tg.Since == 0 {
		return
	}
	say("")
	say("History reads (store.HistoryAsOf at random dates; widest CVE `%s`, widest image CVE `%s`, biggest host `%s`)", tg.Vuln, tg.ImageVuln, tg.Host)
	say("| read | p50 ms | p95 ms | max ms | rows |")
	say("|---|---|---|---|---|")
	rows, err := benchHistory(ctx, st, max(runs, 15), nil)
	if err != nil {
		say("| history reads | ERROR %v | | | |", err)
	}
	for _, r := range rows {
		say("| %s | %s | %s | %s | %d |", r.Name, ms(r.P50), ms(r.P95), ms(r.Max), r.Rows)
	}
	t0 := time.Now()
	bad, err := st.VerifyHistory(ctx)
	say("VerifyHistory: %d violations in %s ms (err %v)", len(bad), ms(time.Since(t0)), err)
}

// historyBenchCases are the history pages of H8: the timeline of the most
// widespread host CVE and image CVE (known and exposed), the date-D views at an
// early, a middle and a late date, and the day view. Empty without history.
func historyBenchCases(st *store.Store) []benchCase {
	tg, err := st.HistoryBenchTargets(context.Background())
	if err != nil || tg.Since == 0 || tg.Vuln == "" {
		return nil
	}
	now := time.Now().Unix()
	at := func(f float64) string {
		return time.Unix(tg.Since+int64(float64(now-tg.Since)*f), 0).UTC().Format("2006-01-02")
	}
	var cs []benchCase
	for _, c := range []struct{ label, id string }{{"host CVE", tg.Vuln}, {"image CVE", tg.ImageVuln}} {
		if c.id == "" {
			continue
		}
		base := "/cves/" + c.id + "/timeline"
		cs = append(cs,
			benchCase{"/history/cve <widest " + c.label + ">", base},
			benchCase{"/history/cve <widest " + c.label + "> exposed", base + "?mode=exposed"},
			benchCase{"/history/cve <widest " + c.label + "> sort lives by host", base + "?tbl=hlives&sort=host&dir=asc&per=100"},
			benchCase{"/history/cve <widest " + c.label + "> containers sort until", base + "?tbl=clives&sort=until&dir=desc&per=100"})
		for _, d := range []struct {
			n string
			f float64
		}{{"early", 0.1}, {"mid", 0.5}, {"late", 0.9}} {
			cs = append(cs,
				benchCase{"/history/cve <widest " + c.label + "> date " + d.n + " known", base + "?date=" + at(d.f)},
				benchCase{"/history/cve <widest " + c.label + "> date " + d.n + " exposed", base + "?mode=exposed&date=" + at(d.f)})
		}
	}
	for _, d := range []struct {
		n string
		f float64
	}{{"early", 0.1}, {"mid", 0.5}, {"late", 0.9}} {
		cs = append(cs, benchCase{"/history/day date " + d.n, "/history/day?date=" + at(d.f)})
	}
	cs = append(cs, benchCase{"/history/day sort by findings, per=500", "/history/day?date=" + at(0.5) + "&sort=total&dir=desc&per=500"})
	return cs
}

// scaleBenchProposalsAfterBump times /proposals right after an inventory refresh
// changed ranking data (the epoch went up): the stored ranks are outdated, and
// the request must not rank them again itself. The request starts the background
// ranking, which then runs while the next requests read.
func scaleBenchProposalsAfterBump(t *testing.T, st *store.Store, say func(string, ...any), runs int,
	get func(string, http.Header) (int, int, time.Duration), hd http.Header) {
	ctx := context.Background()
	var ds []time.Duration
	code := 0
	for i := 0; i < runs; i++ {
		if err := st.BumpRankEpochForTest(ctx); err != nil {
			t.Fatal(err)
		}
		var d time.Duration
		code, _, d = get("/proposals", hd)
		ds = append(ds, d)
	}
	say("")
	say("/proposals right after an epoch bump (viewer, %d runs): status %d, p50 %s ms, p95 %s ms, max %s ms", runs, code, ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))

	// The same while an ingest holds the write connection for one second (a
	// collector snapshot or a scan import): a request that writes ranks waits for it.
	ds = ds[:0]
	for i := 0; i < runs; i++ {
		if err := st.BumpRankEpochForTest(ctx); err != nil {
			t.Fatal(err)
		}
		held, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() { done <- st.HoldWriteForTest(ctx, held, release) }()
		<-held
		timer := time.AfterFunc(time.Second, func() { close(release) })
		var d time.Duration
		code, _, d = get("/proposals", hd)
		ds = append(ds, d)
		<-done
		timer.Stop()
	}
	say("/proposals right after an epoch bump, writer busy for 1 s (viewer, %d runs): status %d, p50 %s ms, p95 %s ms, max %s ms", runs, code, ms(pct(ds, 0.5)), ms(pct(ds, 0.95)), ms(pct(ds, 1)))
}
