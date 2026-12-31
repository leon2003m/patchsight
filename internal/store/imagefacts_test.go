package store

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// ---- the packed cell codec ----

func sampleCells() cellSet {
	cs := cellSet{}
	_ = cs.add(cellKey{loc: 1, tier: 0, sev: 1, kind: 2, rem: 1, vec: "network", imp: "code-exec"}, 3, 2)
	_ = cs.add(cellKey{loc: 1, tier: 0, sev: 1, kind: 2, rem: 1, vec: "network", imp: "code-exec"}, 900, 1)
	_ = cs.add(cellKey{loc: 1, tier: 0, sev: 1, kind: 2, rem: 1, vec: "network", imp: "code-exec"}, 70000, 12345)
	_ = cs.add(cellKey{loc: 0, tier: 2, sev: 4, kind: 3, vec: "", imp: "unknown"}, 1, 1)
	return cs
}

func TestCellsRoundTrip(t *testing.T) {
	t.Parallel()
	for _, cs := range []cellSet{{}, sampleCells()} {
		b := encodeCells(cs)
		got, err := decodeCells(b)
		if err != nil {
			t.Fatal(err)
		}
		if len(cs) == 0 && len(got) == 0 {
			continue
		}
		if !reflect.DeepEqual(cs, got) {
			t.Fatalf("round trip: %v != %v", got, cs)
		}
		if string(encodeCells(got)) != string(b) {
			t.Fatal("the encoding is not canonical")
		}
	}
	// packed: a few bytes per (host, count)
	cs := cellSet{}
	k := cellKey{loc: 1, vec: "network", imp: "dos"}
	for h := int64(1); h <= 1000; h++ {
		_ = cs.add(k, h, 1)
	}
	if n := len(encodeCells(cs)); n > 2100 {
		t.Fatalf("1000 hosts take %d bytes, want about 2 per host", n)
	}
}

func TestCellsAddSubtract(t *testing.T) {
	t.Parallel()
	cs := sampleCells()
	k := cellKey{loc: 1, tier: 0, sev: 1, kind: 2, rem: 1, vec: "network", imp: "code-exec"}
	if err := cs.add(k, 3, -2); err != nil {
		t.Fatal(err)
	}
	if _, ok := cs[k][3]; ok {
		t.Fatal("a zero count stays")
	}
	if err := cs.add(k, 3, -1); err == nil {
		t.Fatal("a negative count was accepted")
	}
	for h := range cs[k] {
		_ = cs.add(k, h, -cs[k][h])
	}
	if _, ok := cs[k]; ok {
		t.Fatal("an empty cell stays")
	}
}

func TestCellsDecodeRejectsGarbage(t *testing.T) {
	t.Parallel()
	good := encodeCells(sampleCells())
	for name, b := range map[string][]byte{
		"empty":     {},
		"version":   append([]byte{9}, good[1:]...),
		"truncated": good[:len(good)-1],
		"trailing":  append(append([]byte{}, good...), 0),
		"no hosts":  {cellsVersion, 1, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, err := decodeCells(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCellStats(t *testing.T) {
	t.Parallel()
	cs := sampleCells()
	st := cs.stats()
	if st.n != 2+1+12345+1 || st.hosts != 4 || st.t[0] != 12348 || st.t[2] != 1 || st.s[1] != 12348 || st.s[4] != 1 ||
		st.f[2] != 12348 || st.f[3] != 1 || st.sn[1] != 12348 || st.fn[2] != 12348 || st.rem != 12348 || st.wt != 0 || st.ws != 1 {
		t.Fatalf("stats %+v", st)
	}
	// a host in two cells counts once
	_ = cs.add(cellKey{loc: 0, tier: 1, sev: 2, kind: 1, vec: "local", imp: "dos"}, 3, 5)
	if st := cs.stats(); st.hosts != 4 {
		t.Fatalf("hosts %d", st.hosts)
	}
}

func FuzzCellsDecode(f *testing.F) {
	f.Add(encodeCells(sampleCells()))
	f.Add(encodeCells(cellSet{}))
	f.Add([]byte{cellsVersion, 1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		cs, err := decodeCells(b)
		if err != nil {
			return
		}
		again, err := decodeCells(encodeCells(cs))
		if err != nil {
			t.Fatalf("re-decoding what was decoded: %v", err)
		}
		if len(cs) == len(again) && len(cs) > 0 && !reflect.DeepEqual(cs, again) {
			t.Fatal("decode(encode(x)) != x")
		}
		_ = cs.stats()
	})
}

func FuzzCellsRoundTrip(f *testing.F) {
	f.Add([]byte("seed"), uint8(3))
	f.Add([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}, uint8(40))
	f.Fuzz(func(t *testing.T, data []byte, n uint8) {
		cs := cellSet{}
		vecs := []string{"", "network", "local", "unknown", "\x00x"}
		for i := 0; i+3 < len(data) && i < int(n)*4; i += 4 {
			k := cellKey{loc: data[i] % 2, tier: data[i] % 3, sev: data[i+1] % 5, kind: data[i+1] % 4, rem: data[i+2] % 2,
				vec: vecs[int(data[i+2])%len(vecs)], imp: vecs[int(data[i+3])%len(vecs)]}
			_ = cs.add(k, int64(data[i+3])+1+int64(i)*300, int64(data[i])+1)
		}
		got, err := decodeCells(encodeCells(cs))
		if err != nil {
			t.Fatal(err)
		}
		if len(cs) > 0 && !reflect.DeepEqual(cs, got) {
			t.Fatalf("round trip %v != %v", got, cs)
		}
	})
}

// ---- the write path ----

// The tier, severity and impact ranks of image_findings (migration 0049) are the
// Go functions for every input.
func TestImageFindingsRanksMatchGo(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	var fs []Finding
	n := 0
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "odd"} {
		for _, av := range []string{"network", "adjacent", "local", "physical", "unknown", "weird"} {
			for _, pr := range []string{"none", "low", "high", "unknown"} {
				for _, imp := range []string{"code-exec", "auth-bypass", "privesc", "memory-corruption", "info-leak", "dos", "other", "unknown", "weird"} {
					n++
					fs = append(fs, Finding{Pkg: "p", Installed: "1", VulnID: fmt.Sprintf("CVE-%d", n), Severity: sev, Status: "affected", Title: "t",
						AttackVector: av, PrivRequired: pr, Impact: imp, UserInteraction: "none", FixedVersion: []string{"", "2"}[n%2]})
				}
			}
		}
	}
	if err := s.SaveImageScan(ctx, "sha256:x", "r@sha256:x", "db", 0, fs); err != nil {
		t.Fatal(err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT severity,attack_vector,priv_required,impact,fixed_version,tier_rank,sevrank,impact_rank,hasfix FROM image_findings`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := 0
	for rows.Next() {
		var sev, av, pr, imp, fixed string
		var tier, sr, ir, hf int
		if err := rows.Scan(&sev, &av, &pr, &imp, &fixed, &tier, &sr, &ir, &hf); err != nil {
			t.Fatal(err)
		}
		seen++
		if want := PriorityFix(sev, av, pr, imp, fixed != "", false); Tiers[tier] != want {
			t.Fatalf("%s/%s/%s/%s: SQL tier %s, Priority %s", sev, av, pr, imp, Tiers[tier], want)
		}
		if ir != impactRank(imp) || sr != severityRankOf(sev) || (hf == 1) != (fixed != "") {
			t.Fatalf("ranks of %s/%s: %d %d %d", sev, imp, sr, ir, hf)
		}
	}
	if seen != n {
		t.Fatalf("%d rows, want %d", seen, n)
	}
}

func randImageFindings(r *rand.Rand, pool, n int) []Finding {
	sevs := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}
	vecs := []string{"network", "local", "adjacent", "physical", "unknown"}
	imps := []string{"code-exec", "privesc", "info-leak", "dos", "other", "unknown", "auth-bypass", "memory-corruption"}
	privs := []string{"none", "low", "high", "unknown"}
	var fs []Finding
	for i := 0; i < n; i++ {
		c := r.Intn(pool)
		fs = append(fs, Finding{Pkg: fmt.Sprintf("lib%d", r.Intn(3)), Installed: "1", VulnID: fmt.Sprintf("CVE-2026-%04d", c), Severity: sevs[r.Intn(len(sevs))],
			Status: "affected", Title: "img", AttackVector: vecs[r.Intn(len(vecs))], PrivRequired: privs[r.Intn(len(privs))], Impact: imps[r.Intn(len(imps))],
			RemoteUnauth: r.Intn(4) == 0, FixedVersion: []string{"", "2"}[r.Intn(2)]})
	}
	return fs
}

// Random sequences of every kind of write leave the derived tables equal to a
// recomputation from the rows (VerifyAggregates after each step: the plain join
// of containers, image scans and image findings).
func TestImageFactsRandomEvents(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	r := rand.New(rand.NewSource(11))
	steps := 60
	if raceEnabled { // the race detector makes each verified step ~10x slower
		steps = 7
	}
	digests := []string{}
	for d := 0; d < 6; d++ {
		digests = append(digests, fmt.Sprintf("sha256:%064d", d))
	}
	cur := map[string][]Finding{}
	verifyAggregates(t, s, "start")
	for step := 0; step < steps; step++ {
		ev := r.Intn(12)
		d := digests[r.Intn(len(digests))]
		name := fmt.Sprintf("step %d event %d", step, ev)
		switch ev {
		case 0: // an image scan with other findings
			cur[d] = randImageFindings(r, 30, 5+r.Intn(30))
			name += " scan"
			if err := s.SaveImageScan(ctx, d, "reg.example/team/x@"+d, "db", 0, cur[d]); err != nil {
				t.Fatal(err)
			}
		case 1: // the same findings again
			if cur[d] == nil {
				continue
			}
			name += " unchanged rescan"
			if err := s.SaveImageScan(ctx, d, "reg.example/team/x@"+d, "db", 0, cur[d]); err != nil {
				t.Fatal(err)
			}
		case 2: // a few findings changed
			fs := append([]Finding(nil), cur[d]...)
			for i := range fs {
				if r.Intn(4) == 0 {
					fs[i].Severity = []string{"CRITICAL", "LOW"}[r.Intn(2)]
					fs[i].FixedVersion = []string{"", "9"}[r.Intn(2)]
				}
			}
			if len(fs) > 3 {
				fs = fs[:len(fs)-r.Intn(3)]
			}
			cur[d] = fs
			name += " changed rescan"
			if err := s.SaveImageScan(ctx, d, "reg.example/team/x@"+d, "db", 0, fs); err != nil {
				t.Fatal(err)
			}
		case 11: // a batch of scans, one digest possibly twice
			var in []ImageScanInput
			for i := 0; i < 2+r.Intn(3); i++ {
				bd := digests[r.Intn(len(digests))]
				if i == 1 && r.Intn(2) == 0 {
					bd = in[0].Digest
				}
				cur[bd] = randImageFindings(r, 30, 3+r.Intn(30))
				in = append(in, ImageScanInput{Digest: bd, Ref: "reg.example/team/x@" + bd, DBVersion: "db", Findings: cur[bd]})
			}
			name += " batch"
			if err := s.SaveImageScans(ctx, in); err != nil {
				t.Fatal(err)
			}
		case 3: // failure
			name += " failure"
			if err := s.SaveImageScanFailure(ctx, d, "reg.example/team/x@"+d, "boom"); err != nil {
				t.Fatal(err)
			}
		case 4, 5: // containers added, removed, moved
			snaps := perfSnapshots(t, s)
			i := r.Intn(len(snaps))
			switch r.Intn(3) {
			case 0:
				snaps[i].Containers = append(snaps[i].Containers, inventory.Container{Name: fmt.Sprintf("n%d", step), ImageRef: "x:1", ImageDigest: d,
					ScanRef: "reg.example/team/x@" + d, State: "running"})
			case 1:
				if len(snaps[i].Containers) > 0 {
					snaps[i].Containers = snaps[i].Containers[1:]
				}
			case 2:
				if len(snaps[i].Containers) > 0 {
					snaps[i].Containers[0].ImageDigest = d
					snaps[i].Containers[0].ScanRef = "reg.example/team/x@" + d
				}
			}
			snaps[i].ContainersKnown = true
			name += " containers"
			if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
				t.Fatal(err)
			}
		case 6: // tenant move, also to none
			snaps := perfSnapshots(t, s)
			i := r.Intn(len(snaps))
			snaps[i].TenantID = []string{"a", "b", "", "c"}[r.Intn(4)]
			name += " tenant"
			if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
				t.Fatal(err)
			}
		case 7: // a host is gone, then pruned
			snaps := perfSnapshots(t, s)
			if len(snaps) < 4 {
				continue
			}
			i := r.Intn(len(snaps))
			snaps = append(snaps[:i], snaps[i+1:]...)
			name += " host gone"
			if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
				t.Fatal(err)
			}
			verifyAggregates(t, s, name)
			if err := s.PruneScans(ctx); err != nil {
				t.Fatal(err)
			}
			name += " pruned"
		case 8: // a host scan
			hs, err := queryAll(ctx, s.db, `SELECT name FROM hosts ORDER BY name`, func(r *sql.Rows, n *string) error { return r.Scan(n) })
			if err != nil || len(hs) == 0 {
				continue
			}
			fs := randImageFindings(r, 40, 20)
			for i := range fs {
				fs[i].Pkg = "hostpkg"
				fs[i].Installed = fmt.Sprint(i % 3)
				fs[i].VulnID = strings.Replace(fs[i].VulnID, "CVE-2026-", "CVE-2026-0", 1)
			}
			name += " host scan"
			if err := s.SaveScan(ctx, hs[r.Intn(len(hs))], "x", "db", fs); err != nil {
				t.Fatal(err)
			}
		case 9: // feeds
			name += " feeds"
			if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: fmt.Sprintf("CVE-2026-%04d", r.Intn(30)), DateAdded: "2026-01-01"}}, "d"); err != nil {
				t.Fatal(err)
			}
			if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: fmt.Sprintf("CVE-2026-%04d", r.Intn(30)), Score: r.Float64()}}, "d"); err != nil {
				t.Fatal(err)
			}
			s.SetVEX(false, r.Float64())
		case 10: // images no container uses are pruned
			name += " prune images"
			if err := s.PruneImages(ctx); err != nil {
				t.Fatal(err)
			}
		}
		verifyAggregates(t, s, name)
		if step%3 == 0 {
			checkFindingReads(t, s, name)
		}
	}
}

// checkFindingReads compares a few pages of the findings view with the complete
// sorted list (the reads use the image facts, the oracle the plain rows).
func checkFindingReads(t *testing.T, s *Store, step string) {
	t.Helper()
	ctx := context.Background()
	for _, sc := range []Scope{AllScope, TenantScope("a")} {
		for _, f := range []CombinedFilter{{}, {Priority: TierNow}, {Location: LocContainer, Fix: FixNone}} {
			base, err := s.listCombinedSlow(ctx, sc, f, 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			for _, srt := range []string{"", SortID, SortHost, SortPackage} {
				for _, pg := range [][2]int{{0, 8}, {3, 7}, {len(base.Findings) - 5, 8}} {
					pf := f
					pf.Sort = srt
					got, err := s.ListCombinedPage(ctx, sc, pf, max(0, pg[0]), pg[1])
					if err != nil {
						t.Fatal(err)
					}
					want := expectedPage(base.Findings, nil, srt, false, max(0, pg[0]), pg[1])
					g, w := normalizeList(CombinedList{Findings: got.Findings}), normalizeList(CombinedList{Findings: want})
					if fmt.Sprint(keysOf(g.Findings)) != fmt.Sprint(keysOf(w.Findings)) {
						t.Fatalf("%s: scope %v filter %+v sort %q page %v:\n got  %v\n want %v", step, sc, f, srt, pg, keysOf(g.Findings), keysOf(w.Findings))
					}
				}
			}
		}
	}
}

// the check notices a wrong row of every new table
func TestVerifyAggregatesNoticesImageFactsDrift(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	drift := []string{
		`UPDATE cve_agg SET n=n+1 WHERE (sc,vuln_id)=(SELECT sc,vuln_id FROM cve_agg ORDER BY sc,vuln_id LIMIT 1)`,
		`UPDATE cve_agg SET cells=x'0100' WHERE sc='*' AND vuln_id=(SELECT MIN(vuln_id) FROM cve_agg)`,
		`DELETE FROM cve_agg WHERE sc='a' AND vuln_id=(SELECT MIN(vuln_id) FROM cve_agg WHERE sc='a')`,
		`UPDATE digest_counts SET n=n+1 WHERE digest=(SELECT MIN(digest) FROM digest_counts)`,
		`UPDATE count_rollup SET n=n+1 WHERE sc='*' AND loc=1 AND severity=(SELECT MIN(severity) FROM count_rollup WHERE sc='*' AND loc=1)`,
	}
	if raceEnabled {
		drift = drift[:2] // each check + rebuild is slow under the race detector
	}
	for _, q := range drift {
		res, err := s.db.Exec(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			t.Fatalf("%s: no row", q)
		}
		if bad, err := s.VerifyAggregates(ctx); err != nil || len(bad) == 0 {
			t.Fatalf("%s: not noticed (%v, %v)", q, bad, err)
		}
		if err := s.rebuildForTest(ctx); err != nil {
			t.Fatal(err)
		}
		verifyAggregates(t, s, "after the rebuild")
	}
	// a host number that belongs to another tenant in a tenant row
	var vuln string
	if err := s.db.QueryRow(`SELECT vuln_id FROM cve_agg WHERE sc='a' LIMIT 1`).Scan(&vuln); err != nil {
		t.Fatal(err)
	}
	var blob []byte
	if err := s.db.QueryRow(`SELECT cells FROM cve_agg WHERE sc='a' AND vuln_id=?`, vuln).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	cs, err := decodeCells(blob)
	if err != nil {
		t.Fatal(err)
	}
	var otherTenantHid int64
	if err := s.db.QueryRow(`SELECT hid FROM host_ids WHERE name IN (SELECT name FROM hosts WHERE tenant_id='b') LIMIT 1`).Scan(&otherTenantHid); err != nil {
		t.Fatal(err)
	}
	for k := range cs {
		_ = cs.add(k, otherTenantHid, 1)
		break
	}
	if _, err := s.db.Exec(`UPDATE cve_agg SET cells=? WHERE sc='a' AND vuln_id=?`, encodeCells(cs), vuln); err != nil {
		t.Fatal(err)
	}
	bad, err := s.VerifyAggregates(ctx)
	if err != nil || !strings.Contains(strings.Join(bad, "\n"), "another tenant") {
		t.Fatalf("a foreign host in a tenant row: %v %v", bad, err)
	}
}

// ---- write amplification ----

// touchCounter counts the rows written to the three summary tables of the image
// facts (temporary triggers on the connection) and total_changes().
type touchCounter struct{ s *Store }

func newTouchCounter(t *testing.T, s *Store) touchCounter {
	t.Helper()
	if _, err := s.db.Exec(`CREATE TEMP TABLE touch(tbl TEXT)`); err != nil {
		t.Fatal(err)
	}
	for _, tb := range []string{"cve_agg", "count_rollup", "digest_counts"} {
		for _, ev := range []string{"INSERT", "UPDATE", "DELETE"} {
			if _, err := s.db.Exec(fmt.Sprintf(`CREATE TEMP TRIGGER touch_%s_%s AFTER %s ON main.%s BEGIN INSERT INTO touch VALUES ('%s'); END`, tb, ev, ev, tb, tb)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return touchCounter{s}
}

func (c touchCounter) reset(t *testing.T) {
	t.Helper()
	if _, err := c.s.db.Exec(`DELETE FROM temp.touch`); err != nil {
		t.Fatal(err)
	}
}

func (c touchCounter) rows(t *testing.T) map[string]int {
	t.Helper()
	rs, err := queryAll(context.Background(), c.s.db, `SELECT tbl, COUNT(*) FROM temp.touch GROUP BY 1`, func(r *sql.Rows, x *[2]any) error {
		var n int
		var tb string
		if err := r.Scan(&tb, &n); err != nil {
			return err
		}
		x[0], x[1] = tb, n
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, r := range rs {
		out[r[0].(string)] = r[1].(int)
	}
	return out
}

func (c touchCounter) total(t *testing.T) int {
	t.Helper()
	var n int
	if err := c.s.db.QueryRow(`SELECT total_changes()`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// fleetWithImages builds a fleet of n hosts (two tenants) that each run their own
// scanned image, plus three hosts that run the shared digest "sha256:new" without
// a scan yet.
func fleetWithImages(t *testing.T, n int) *Store {
	t.Helper()
	s := open(t)
	ctx := context.Background()
	r := rand.New(rand.NewSource(3))
	var snaps []HostSnapshot
	for i := 0; i < n; i++ {
		d := fmt.Sprintf("sha256:%064d", i)
		h := HostSnapshot{Name: fmt.Sprintf("h%03d", i), ZabbixID: fmt.Sprint(i), TenantID: []string{"a", "b"}[i%2], ContainersKnown: true,
			Containers: []inventory.Container{{Name: "c", ImageRef: "x:1", ImageDigest: d, ScanRef: "reg.example/t/x@" + d, State: "running"}}}
		if i < 3 {
			h.Containers = append(h.Containers, inventory.Container{Name: "shared", ImageRef: "s:1", ImageDigest: "sha256:new", ScanRef: "reg.example/t/s@sha256:new", State: "running"})
		}
		snaps = append(snaps, h)
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		d := fmt.Sprintf("sha256:%064d", i)
		if err := s.SaveImageScan(ctx, d, "reg.example/t/x@"+d, "db", 0, randImageFindings(r, 40, 30)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < n; i++ { // host findings too
		if err := s.SaveScan(ctx, fmt.Sprintf("h%03d", i), "x", "db", randImageFindings(r, 40, 10)); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// The regression test for the cost of an image scan: an unchanged rescan writes no
// summary row, and a new digest costs the same number of row changes in a small
// and in a large fleet (it depends on the digest, not on the fleet).
func TestImageScanWriteAmplification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	measure := func(n int) (rows map[string]int, total, unchanged int, unchangedTotal int) {
		s := fleetWithImages(t, n)
		verifyAggregates(t, s, fmt.Sprintf("fleet of %d", n))
		c := newTouchCounter(t, s)
		d := fmt.Sprintf("sha256:%064d", 1)
		fs := randImageFindings(rand.New(rand.NewSource(3)), 40, 30) // different from the stored ones
		// an unchanged rescan of an existing digest
		if err := s.SaveImageScan(ctx, d, "reg.example/t/x@"+d, "db", 0, fsOf(t, s, d)); err != nil {
			t.Fatal(err)
		}
		c.reset(t)
		before := c.total(t)
		if err := s.SaveImageScan(ctx, d, "reg.example/t/x@"+d, "db", 0, fsOf(t, s, d)); err != nil {
			t.Fatal(err)
		}
		unchanged = 0
		for _, v := range c.rows(t) {
			unchanged += v
		}
		unchangedTotal = c.total(t) - before
		// a new digest on three hosts
		c.reset(t)
		before = c.total(t)
		if err := s.SaveImageScan(ctx, "sha256:new", "reg.example/t/s@sha256:new", "db", 0, fs); err != nil {
			t.Fatal(err)
		}
		rows, total = c.rows(t), c.total(t)-before
		verifyAggregates(t, s, "new digest")
		return
	}
	small, large := 20, 200
	if raceEnabled {
		small, large = 8, 40
	}
	r20, t20, u20, ut20 := measure(small)
	r200, t200, u200, ut200 := measure(large)
	if u20 != 0 || u200 != 0 {
		t.Fatalf("an unchanged rescan wrote %d / %d summary rows", u20, u200)
	}
	if ut20 != ut200 {
		t.Errorf("an unchanged rescan made %d changes in 20 hosts, %d in 200", ut20, ut200)
	}
	if !reflect.DeepEqual(r20, r200) || t20 != t200 {
		t.Fatalf("a new digest costs %v (%d changes) in 20 hosts and %v (%d changes) in 200", r20, t20, r200, t200)
	}
	if r20["cve_agg"] == 0 || r20["digest_counts"] == 0 {
		t.Fatalf("nothing was written for a new digest: %v", r20)
	}
	t.Logf("new digest: %v, %d changes; unchanged rescan: %d changes", r20, t20, ut20)
}

// fsOf reads the findings of a digest back as scan input.
func fsOf(t *testing.T, s *Store, digest string) []Finding {
	t.Helper()
	fs, err := queryAll(context.Background(), s.db, `SELECT pkg,installed,vuln_id,severity,fixed_version,status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth FROM image_findings WHERE digest=?`,
		func(r *sql.Rows, f *Finding) error {
			return r.Scan(&f.Pkg, &f.Installed, &f.VulnID, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL, &f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth)
		}, digest)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

// ---- tenant isolation ----

// A digest that runs only in tenant b gives tenant a no row and no count, and a
// tenant row holds only hosts of that tenant.
func TestImageFactsTenantIsolation(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	d := "sha256:onlyb"
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "ha", ZabbixID: "1", TenantID: "a"},
		{Name: "hb", ZabbixID: "2", TenantID: "b", ContainersKnown: true, Containers: []inventory.Container{{Name: "c", ImageRef: "x:1", ImageDigest: d, ScanRef: "r/x@" + d, State: "running"}}},
		{Name: "hn", ZabbixID: "3", ContainersKnown: true, Containers: []inventory.Container{{Name: "c", ImageRef: "x:1", ImageDigest: d, ScanRef: "r/x@" + d, State: "running"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScan(ctx, d, "r/x@"+d, "db", 0, []Finding{
		{Pkg: "p", Installed: "1", VulnID: "CVE-2030-1", Severity: "HIGH", Status: "affected", Title: "t", AttackVector: "network", PrivRequired: "none", Impact: "code-exec", RemoteUnauth: true}}); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		var n int
		if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT COUNT(*) FROM cve_agg WHERE sc='a'`); n != 0 {
		t.Fatalf("tenant a has %d CVE rows of an image it does not run", n)
	}
	if n := count(`SELECT COUNT(*) FROM count_rollup WHERE sc='a'`); n != 0 {
		t.Fatalf("tenant a has %d rollup rows", n)
	}
	if n := count(`SELECT hosts FROM cve_agg WHERE sc='b' AND vuln_id='CVE-2030-1'`); n != 1 {
		t.Fatalf("tenant b sees %d hosts", n)
	}
	if n := count(`SELECT hosts FROM cve_agg WHERE sc='*' AND vuln_id='CVE-2030-1'`); n != 2 {
		t.Fatalf("* sees %d hosts, want 2 (hb and the host without a tenant)", n)
	}
	if n := count(`SELECT COUNT(*) FROM count_rollup WHERE sc='' OR sc IS NULL`); n != 0 {
		t.Fatalf("%d rollup rows for hosts without a tenant", n)
	}
	// the read side: the tenant scope's counts come from its own rollup rows
	q, args, ok := rollupCounts(CombinedFilter{scope: TenantScope("a")}, 1)
	if !ok {
		t.Fatal("no rollup read for a tenant scope")
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Next() {
		t.Fatal("tenant a counts a container finding of tenant b")
	}
	_ = rows.Close()
	// a tenant move takes the entries along; the zero scope has no rollup scope
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "ha", ZabbixID: "1", TenantID: "a"},
		{Name: "hb", ZabbixID: "2", TenantID: "a", ContainersKnown: true, Containers: []inventory.Container{{Name: "c", ImageRef: "x:1", ImageDigest: d, ScanRef: "r/x@" + d, State: "running"}}},
		{Name: "hn", ZabbixID: "3", ContainersKnown: true, Containers: []inventory.Container{{Name: "c", ImageRef: "x:1", ImageDigest: d, ScanRef: "r/x@" + d, State: "running"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT COUNT(*) FROM cve_agg WHERE sc='b'`); n != 0 {
		t.Fatalf("tenant b keeps %d rows after its only host moved away", n)
	}
	if n := count(`SELECT hosts FROM cve_agg WHERE sc='a' AND vuln_id='CVE-2030-1'`); n != 1 {
		t.Fatalf("tenant a sees %d hosts after the move", n)
	}
	verifyAggregates(t, s, "after the tenant move")
	if _, ok := rollupScope(Scope{}); ok {
		t.Fatal("the zero scope has a rollup scope")
	}
}
