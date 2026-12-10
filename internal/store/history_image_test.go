package store

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func imgDig(i int) string { return fmt.Sprintf("sha256:%064x", i+1) }

func ifnd(vuln, pkg, ver, sev, fixed string) Finding {
	return Finding{Pkg: pkg, Installed: ver, VulnID: vuln, Severity: sev, FixedVersion: fixed, Status: "affected",
		AttackVector: "network", PrivRequired: "none", Impact: "code-exec"}
}

type imgEnv struct {
	t     *testing.T
	s     *Store
	clock time.Time
	ctx   context.Context
}

func newImgEnv(t *testing.T, on bool) *imgEnv {
	t.Helper()
	e := &imgEnv{t: t, s: open(t), clock: time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC), ctx: context.Background()}
	e.s.now = func() time.Time { return e.clock }
	e.s.SetHistory(HistoryOptions{Enabled: on})
	return e
}

func (e *imgEnv) tick() { e.clock = e.clock.Add(time.Hour) }

func (e *imgEnv) snap(hosts ...HostSnapshot) {
	e.t.Helper()
	if err := e.s.ReplaceSnapshot(e.ctx, hosts); err != nil {
		e.t.Fatal(err)
	}
}

func host(name string, cs ...inventory.Container) HostSnapshot {
	return HostSnapshot{Name: name, ZabbixID: "z" + name, ContainersKnown: true, Containers: cs}
}

func (e *imgEnv) scan(dig string, limits []string, fs ...Finding) {
	e.t.Helper()
	if err := e.s.SaveImageScanLimits(e.ctx, dig, e.scanRef(dig), "db", 0, fs, limits); err != nil {
		e.t.Fatal(err)
	}
}

// scanRef is the scan reference the containers of dig name (the fixtures use one per digest), so
// that a scan proves it for every host (containers.ref_ok).
func (e *imgEnv) scanRef(dig string) string {
	var ref string
	if err := e.s.db.QueryRow(`SELECT COALESCE(MIN(scan_ref),'') FROM containers WHERE image_digest=? AND scan_ref<>''`, dig).Scan(&ref); err != nil {
		e.t.Fatal(err)
	}
	if ref == "" {
		ref = "reg/x@" + dig
	}
	return ref
}

func (e *imgEnv) count(q string, args ...any) int { return histCount(e.t, e.s, q, args...) }

// imgHistRows counts the rows of every table the image hooks write.
func (e *imgEnv) imgHistRows() int {
	n := 0
	for _, tbl := range []string{"image_life", "container_deploy", "image_transitions", "digest_gaps", "daily_host_activity", "host_events"} {
		n += e.count(`SELECT COUNT(*) FROM ` + tbl)
	}
	return n
}

func (e *imgEnv) verify(step string) {
	e.t.Helper()
	bad, err := e.s.VerifyHistory(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(bad) > 0 {
		e.t.Fatalf("%s: VerifyHistory: %v", step, bad)
	}
}

// lifeCheck: for every digest whose last scan was clean the open lives equal the
// image_findings keys.
func (e *imgEnv) lifeCheck(step string) {
	e.t.Helper()
	get := func(q string) []string {
		rows, err := e.s.db.Query(q)
		if err != nil {
			e.t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var k string
			if err := rows.Scan(&k); err != nil {
				e.t.Fatal(err)
			}
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	keys := get(`SELECT DISTINCT f.digest||'|'||f.vuln_id||'|'||f.pkg FROM image_findings f JOIN image_scans s ON s.digest=f.digest WHERE s.ok=1 AND s.limits=''`)
	lives := get(`SELECT DISTINCT d.digest||'|'||l.vuln_id||'|'||l.pkg FROM image_life l JOIN hist_digests d ON d.id=l.digest_id
 JOIN image_scans s ON s.digest=d.digest WHERE l.closed_at IS NULL AND s.ok=1 AND s.limits=''`)
	if strings.Join(keys, "\n") != strings.Join(lives, "\n") {
		e.t.Fatalf("%s: open image lives differ from image_findings\nfindings: %v\nlives: %v", step, keys, lives)
	}
}

func TestHistoryImageLifecycle(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d1, d2 := imgDig(0), imgDig(1)
	e.snap(host("a", ctr("web", d1, "r/web", "")))
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""), ifnd("CVE-2", "liby", "1", "LOW", "2"))
	e.verify("first")
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE initial=1 AND closed_at IS NULL`); n != 2 {
		t.Fatalf("initial lives %d", n)
	}
	// a changed rescan: CVE-1 gone (db change), CVE-3 new, CVE-2 gets worse
	e.tick()
	e.scan(d1, nil, ifnd("CVE-2", "liby", "1", "CRITICAL", "2"), ifnd("CVE-3", "libz", "1", "MEDIUM", ""))
	e.lifeCheck("changed")
	e.verify("changed")
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE closed_at IS NOT NULL AND reason=3 AND vuln_id='CVE-1'`); n != 1 {
		t.Fatalf("db_change close %d", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE vuln_id='CVE-3' AND initial=0 AND closed_at IS NULL`); n != 1 {
		t.Fatalf("later open %d", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE vuln_id='CVE-2' AND sevrank=0 AND closed_at IS NULL`); n != 1 {
		t.Fatalf("update in place %d", n)
	}
	// failure: nothing closes, gap opens; the clean scan closes the gap
	e.tick()
	if err := e.s.SaveImageScanFailure(e.ctx, d1, e.scanRef(d1), "boom"); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE closed_at IS NULL`); n != 2 {
		t.Fatalf("failure changed lives: %d", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM digest_gaps WHERE until_at IS NULL AND kind='failed'`); n != 1 {
		t.Fatal("gap not opened")
	}
	e.verify("failure")
	e.tick()
	e.scan(d1, nil, ifnd("CVE-2", "liby", "1", "CRITICAL", "2"))
	if e.count(`SELECT COUNT(*) FROM digest_gaps WHERE until_at IS NULL`) != 0 {
		t.Fatal("gap not closed")
	}
	e.lifeCheck("after failure")
	// a limited scan opens but closes nothing
	e.tick()
	e.scan(d1, []string{LimitOSEOL}, ifnd("CVE-9", "libq", "1", "HIGH", ""))
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE closed_at IS NULL`); n != 2 {
		t.Fatalf("limited scan: %d open lives", n)
	}
	e.verify("limited")
	// transition: web moves to d2
	e.tick()
	e.snap(host("a", ctr("web", d2, "r/web", "")))
	e.tick()
	e.scan(d2, nil, ifnd("CVE-2", "liby", "2", "CRITICAL", "2"), ifnd("CVE-7", "libn", "1", "LOW", ""))
	e.verify("transition")
	var fixed, intro int
	if err := e.s.db.QueryRow(`SELECT fixed, introduced FROM image_transitions`).Scan(&fixed, &intro); err != nil {
		t.Fatal(err)
	}
	if fixed != 1 || intro != 1 { // d1: CVE-2, CVE-9 open; d2: CVE-2, CVE-7
		t.Errorf("transition fixed=%d introduced=%d", fixed, intro)
	}
	if n := e.count(`SELECT COUNT(*) FROM hist_digests WHERE retired_at IS NOT NULL`); n != 1 {
		t.Errorf("retired %d", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL AND prev_digest_id<>0`); n != 1 {
		t.Errorf("open deployment with prev: %d", n)
	}
	if n := e.count(`SELECT deploys FROM daily_host_activity`); n != 1 {
		t.Errorf("deploys counter %d", n)
	}
}

func TestHistoryImageUnchangedWritesNothing(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(0)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	fs := []Finding{ifnd("CVE-1", "libx", "1", "HIGH", "2"), ifnd("CVE-2", "liby", "1", "LOW", "")}
	e.scan(d, nil, fs...)
	before := e.imgHistRows()
	lives := e.count(`SELECT COUNT(*) FROM image_life`)
	for i := 0; i < 3; i++ {
		e.tick()
		e.scan(d, nil, fs...)
		e.snap(host("a", ctr("web", d, "r/web", "")))
	}
	if after := e.imgHistRows(); after != before {
		t.Fatalf("history rows %d -> %d on unchanged rescans", before, after)
	}
	if n := e.count(`SELECT COUNT(*) FROM image_life`); n != lives || e.count(`SELECT COUNT(*) FROM image_life WHERE opened_at<>(SELECT MIN(opened_at) FROM image_life)`) != 0 {
		t.Fatal("lives touched")
	}
	e.verify("unchanged")
}

func TestHistoryImageDisabledWritesNothing(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	d := imgDig(0)
	e.snap(host("a", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	e.tick()
	e.scan(d, nil)
	if err := e.s.SaveImageScanFailure(e.ctx, d, "r/web", "x"); err != nil {
		t.Fatal(err)
	}
	e.snap()
	if n := e.imgHistRows(); n != 0 {
		t.Fatalf("%d rows with history off", n)
	}
	if err := e.s.HistoryBackfillImages(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM image_life`); n != 0 {
		t.Fatal("backfill wrote with history off")
	}
}

// 200 containers on one image write the same number of history rows as one.
func TestHistoryImageNoFanOut(t *testing.T) {
	t.Parallel()
	rows := func(n int) int {
		e := newImgEnv(t, true)
		d := imgDig(0)
		var hs []HostSnapshot
		for i := 0; i < n; i++ {
			hs = append(hs, host(fmt.Sprintf("h%03d", i), ctr("web", d, "r/web", "")))
		}
		// one host carries the deployments of the n; compare lives, transitions
		// and gaps (deployments are per container by design)
		e.snap(hs...)
		fs := []Finding{ifnd("CVE-1", "libx", "1", "HIGH", "2"), ifnd("CVE-2", "liby", "1", "LOW", "")}
		e.scan(d, nil, fs...)
		e.tick()
		e.scan(d, nil, fs[0], ifnd("CVE-3", "libz", "1", "LOW", ""))
		if err := e.s.SaveImageScanFailure(e.ctx, d, "r/web", "x"); err != nil {
			t.Fatal(err)
		}
		e.verify("fanout")
		return e.count(`SELECT (SELECT COUNT(*) FROM image_life)+(SELECT COUNT(*) FROM image_transitions)+(SELECT COUNT(*) FROM digest_gaps)`)
	}
	if one, many := rows(1), rows(200); one != many {
		t.Fatalf("history rows: 1 container %d, 200 containers %d", one, many)
	}
}

func TestHistoryImageBackfill(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, false)
	d1, d2 := imgDig(0), imgDig(1)
	e.snap(host("a", ctr("web", d1, "r/web", ""), ctr("db", d2, "r/db", "")))
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "HIGH", "2"), ifnd("CVE-2", "liby", "1", "LOW", ""))
	e.scan(d2, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	e.s.SetHistory(HistoryOptions{Enabled: true})
	e.tick()
	if err := e.s.HistoryBackfillImages(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM image_life WHERE closed_at IS NULL AND initial=1`); n != 3 {
		t.Fatalf("backfilled lives %d", n)
	}
	e.lifeCheck("backfill")
	e.verify("backfill")
	rows := e.imgHistRows()
	if err := e.s.HistoryBackfillImages(e.ctx); err != nil {
		t.Fatal(err)
	}
	// a second run, even with the done mark removed, writes nothing
	if _, err := e.s.db.Exec(`DELETE FROM history_state WHERE k LIKE 'images_backfill%'`); err != nil {
		t.Fatal(err)
	}
	if err := e.s.HistoryBackfillImages(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.imgHistRows(); n != rows {
		t.Fatalf("second backfill wrote rows: %d -> %d", rows, n)
	}
	// the next unchanged rescan continues the backfilled lives
	e.tick()
	e.scan(d1, nil, ifnd("CVE-1", "libx", "1", "HIGH", "2"), ifnd("CVE-2", "liby", "1", "LOW", ""))
	if n := e.count(`SELECT COUNT(*) FROM image_life`); n != 3 {
		t.Fatalf("lives after rescan %d", n)
	}
	// a snapshot after enabling history records the baseline deployments
	e.snap(host("a", ctr("web", d1, "r/web", ""), ctr("db", d2, "r/db", "")))
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE from_after=0 AND to_at IS NULL`); n != 2 {
		t.Fatalf("baseline deployments %d", n)
	}
	e.verify("baseline")
}

func TestHistoryImageHostGoneSweep(t *testing.T) {
	t.Parallel()
	e := newImgEnv(t, true)
	d := imgDig(0)
	e.snap(host("a", ctr("web", d, "r/web", "")), host("b", ctr("web", d, "r/web", "")))
	e.scan(d, nil, ifnd("CVE-1", "libx", "1", "HIGH", ""))
	e.tick()
	e.snap(host("b", ctr("web", d, "r/web", ""))) // a gone
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); n != 2 {
		t.Fatalf("deployments closed at once: %d", n)
	}
	e.verify("gone")
	e.clock = e.clock.Add(30 * 24 * time.Hour)
	if _, err := e.s.HistorySweepGone(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); n != 1 {
		t.Fatalf("after sweep: %d open", n)
	}
	if n := e.count(`SELECT COUNT(*) FROM hist_digests WHERE retired_at IS NOT NULL`); n != 0 {
		t.Fatal("digest still used by b was retired")
	}
	e.snap(host("a", ctr("web", d, "r/web", "")), host("b", ctr("web", d, "r/web", "")))
	e.verify("returned")
	if n := e.count(`SELECT COUNT(*) FROM container_deploy WHERE to_at IS NULL`); n != 2 {
		t.Fatalf("returned host deployments: %d", n)
	}
	e.snap(host("a"), host("b"))
	e.verify("emptied")
	if n := e.count(`SELECT COUNT(*) FROM hist_digests WHERE retired_at IS NOT NULL`); n != 1 {
		t.Fatal("digest not retired")
	}
}

func TestHistoryImageRandom(t *testing.T) {
	t.Parallel()
	for seed := int64(1); seed <= 6; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { imgRandom(t, seed) })
	}
}

func imgRandom(t *testing.T, seed int64) {
	e := newImgEnv(t, true)
	rng := rand.New(rand.NewSource(seed))
	const nd, nh = 5, 4
	sevs := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
	pool := func() []Finding {
		var fs []Finding
		for i := 0; i < 8; i++ {
			if rng.Intn(2) == 0 {
				fixed := ""
				if rng.Intn(2) == 0 {
					fixed = "9"
				}
				fs = append(fs, ifnd(fmt.Sprintf("CVE-%d", i), fmt.Sprintf("pkg%d", i%4), fmt.Sprint(rng.Intn(2)), sevs[rng.Intn(4)], fixed))
			}
		}
		return fs
	}
	hosts := make([]map[string]int, nh) // host -> container -> digest index
	present := make([]bool, nh)
	for i := range hosts {
		hosts[i] = map[string]int{}
		present[i] = true
	}
	cur := make([][]Finding, nd)
	snapshot := func() {
		var hs []HostSnapshot
		for i := 0; i < nh; i++ {
			if !present[i] {
				continue
			}
			var cs []inventory.Container
			names := make([]string, 0)
			for n := range hosts[i] {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				cs = append(cs, ctr(n, imgDig(hosts[i][n]), "r/"+n, ""))
			}
			hs = append(hs, host(fmt.Sprintf("h%d", i), cs...))
		}
		e.snap(hs...)
	}
	snapshot()
	for step := 0; step < 120; step++ {
		e.tick()
		d := rng.Intn(nd)
		what := ""
		switch rng.Intn(9) {
		case 0, 1:
			what = "scan"
			cur[d] = pool()
			e.scan(imgDig(d), nil, cur[d]...)
		case 2:
			what = "rescan"
			e.scan(imgDig(d), nil, cur[d]...)
		case 3:
			what = "failure"
			if err := e.s.SaveImageScanFailure(e.ctx, imgDig(d), "r/x", "boom"); err != nil {
				t.Fatal(err)
			}
		case 4:
			what = "limited"
			cur[d] = pool()
			e.scan(imgDig(d), []string{LimitOSUnknown}, cur[d]...)
		case 5:
			what = "container add/move"
			h := rng.Intn(nh)
			hosts[h][fmt.Sprintf("c%d", rng.Intn(3))] = d
			snapshot()
		case 6:
			what = "container remove"
			h := rng.Intn(nh)
			for n := range hosts[h] {
				delete(hosts[h], n)
				break
			}
			snapshot()
		case 7:
			what = "host gone/back"
			h := rng.Intn(nh)
			present[h] = !present[h]
			snapshot()
			if rng.Intn(3) == 0 {
				e.clock = e.clock.Add(10 * 24 * time.Hour)
				if _, err := e.s.HistorySweepGone(e.ctx); err != nil {
					t.Fatal(err)
				}
			}
		case 8:
			what = "prune"
			if err := e.s.PruneImages(e.ctx); err != nil {
				t.Fatal(err)
			}
		}
		step := fmt.Sprintf("seed %d step %d %s", seed, step, what)
		e.verify(step)
		e.lifeCheck(step)
	}
}
