package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"runtime/pprof"
	"slices"
	"testing"
	"time"
)

// TestPerfSyncUpstreamWait times SyncUpstreamWait, which runs after every collection (PW_PERF_SCALE_DB: a private
// copy of a database built by pw-scalegen; the test changes it). The generated images have no versions, so the
// test pairs them: each repository gets two versions, and the newer one has the findings of the older one. That
// is the worst case: every older image is re-evaluated, and half of all images wait.
func TestPerfSyncUpstreamWait(t *testing.T) {
	p := os.Getenv("PW_PERF_SCALE_DB")
	if p == "" {
		t.Skip("set PW_PERF_SCALE_DB to a private copy of a database built by pw-scalegen")
	}
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	ctx := context.Background()
	never := func(MainSoftware) bool { return false }
	syncMedian := func() time.Duration {
		var ds []time.Duration
		for range 5 {
			t0 := time.Now()
			if err := s.SyncUpstreamWait(ctx, never); err != nil {
				t.Fatal(err)
			}
			ds = append(ds, time.Since(t0))
		}
		slices.Sort(ds)
		return ds[2]
	}
	baseline := syncMedian()
	t.Logf("PERF upstream wait, no newer image known: %d ms", baseline.Milliseconds())

	digests, err := queryStrings(ctx, s.db, `SELECT DISTINCT c.image_digest FROM containers c JOIN image_scans i ON i.digest=c.image_digest AND i.ok=1
 WHERE c.image_digest<>'' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	digests = digests[:len(digests)/2*2]
	for i, d := range digests {
		if _, err := s.db.ExecContext(ctx, `UPDATE containers SET image_ref=?1 WHERE image_digest=?2`,
			fmt.Sprintf("docker.io/library/app%d:1.%d", i/2, i%2), d); err != nil {
			t.Fatal(err)
		}
	}
	// only an image whose every reference is proven can wait
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO image_ref_scans(digest,ref,ok,error,scanned_at,retry_at)
 SELECT DISTINCT image_digest,scan_ref,1,'',?1,0 FROM containers WHERE image_digest<>'' AND scan_ref<>''`, s.ts()); err != nil {
		t.Fatal(err)
	}
	type scan struct {
		ref string
		fs  []Finding
	}
	read := func(d string) scan {
		var x scan
		if err := s.db.QueryRowContext(ctx, `SELECT MIN(scan_ref) FROM containers WHERE image_digest=?`, d).Scan(&x.ref); err != nil {
			t.Fatal(err)
		}
		x.fs, err = queryAll(ctx, s.db, `SELECT vuln_id,pkg,installed,severity,iif(waiting_fix<>'',waiting_fix,fixed_version),status,title,url,attack_vector,priv_required,user_interaction,impact,remote_unauth,ecosystem,path
FROM image_findings WHERE digest=?1`, func(r *sql.Rows, f *Finding) error {
			return r.Scan(&f.VulnID, &f.Pkg, &f.Installed, &f.Severity, &f.FixedVersion, &f.Status, &f.Title, &f.URL,
				&f.AttackVector, &f.PrivRequired, &f.UserInteraction, &f.Impact, &f.RemoteUnauth, &f.Ecosystem, &f.Path)
		}, d)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	big, bigN := "", 0
	var newerScans []ImageScanInput
	for i := 0; i < len(digests); i += 2 {
		old, newer := read(digests[i]), read(digests[i+1])
		newerScans = append(newerScans, ImageScanInput{Digest: digests[i+1], Ref: newer.ref, DBVersion: "perf", Findings: old.fs})
		if len(old.fs) > bigN {
			big, bigN = digests[i], len(old.fs)
		}
	}
	if err := s.SaveImageScans(ctx, newerScans); err != nil {
		t.Fatal(err)
	}
	t.Logf("PERF fixture: %d pairs ready", len(newerScans))

	t0 := time.Now()
	if err := s.SyncUpstreamWait(ctx, never); err != nil {
		t.Fatal(err)
	}
	t.Logf("PERF upstream wait, first run (all pairs start to wait): %d ms", time.Since(t0).Milliseconds())
	var waiting, images int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT digest) FROM image_findings WHERE waiting_fix<>''`).Scan(&waiting, &images); err != nil {
		t.Fatal(err)
	}
	if waiting == 0 {
		t.Fatal("no finding waits: the fixture does not measure anything")
	}
	steady := syncMedian()
	t.Logf("PERF upstream wait, per collection, nothing changed: %d ms (%d paired images, %d waiting images, %d waiting findings)",
		steady.Milliseconds(), len(digests), images, waiting)

	// one newer image changes: only the image that waits for it is evaluated again. Three different pairs, with
	// the time of the scan itself (the same change written for one image) and a CPU profile of the sync.
	var ds []time.Duration
	for i, k := range []int{len(newerScans) / 4, len(newerScans) / 2, len(newerScans) * 3 / 4} {
		one := newerScans[k]
		// remove a finding that the older image of the pair waits on, so that the sync has to change it
		var vuln, pkg string
		old := digests[2*k]
		err := s.db.QueryRowContext(ctx, `SELECT vuln_id,pkg FROM image_findings WHERE digest=? AND waiting_fix<>'' LIMIT 1`, old).Scan(&vuln, &pkg)
		if err != nil {
			t.Fatalf("pair %d: no waiting finding to change: %v", k, err)
		}
		fs := slices.DeleteFunc(slices.Clone(one.Findings), func(f Finding) bool { return f.VulnID == vuln && f.Pkg == pkg })
		t0 = time.Now()
		if err := s.SaveImageScan(ctx, one.Digest, one.Ref, "perf", 0, fs); err != nil {
			t.Fatal(err)
		}
		scanned := time.Since(t0)
		prof, err := os.Create(fmt.Sprintf("%s.sync%d.prof", p, i))
		if err != nil {
			t.Fatal(err)
		}
		if err := pprof.StartCPUProfile(prof); err != nil {
			t.Fatal(err)
		}
		t0 = time.Now()
		err = s.SyncUpstreamWait(ctx, never)
		d := time.Since(t0)
		pprof.StopCPUProfile()
		if err := errors.Join(err, prof.Close()); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, d)
		var fixable int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM image_findings WHERE digest=? AND vuln_id=? AND pkg=? AND fixed_version<>''`,
			old, vuln, pkg).Scan(&fixable); err != nil {
			t.Fatal(err)
		}
		if fixable == 0 {
			t.Fatalf("pair %d: the older image still waits although the newer one is without the finding", k)
		}
		t.Logf("PERF upstream wait, per collection, one newer image changed (%d findings): %d ms (its scan: %d ms)",
			len(one.Findings), d.Milliseconds(), scanned.Milliseconds())
	}
	slices.Sort(ds)
	changedOne := ds[1]

	s.upstream = newUpstreamState()
	t0 = time.Now()
	if err := s.SyncUpstreamWait(ctx, never); err != nil {
		t.Fatal(err)
	}
	t.Logf("PERF upstream wait, first run after a restart: %d ms", time.Since(t0).Milliseconds())

	x := read(big) // as the scanner reports it: an unchanged rescan
	t0 = time.Now()
	if err := s.SaveImageScan(ctx, big, x.ref, "perf", 0, x.fs); err != nil {
		t.Fatal(err)
	}
	t.Logf("PERF upstream wait, scan of the biggest waiting image (%d findings): %d ms", bigN, time.Since(t0).Milliseconds())
	if added := max(steady, changedOne) - baseline; added > time.Second {
		t.Errorf("SyncUpstreamWait adds %v per collection, want at most 1s", added)
	}
}
