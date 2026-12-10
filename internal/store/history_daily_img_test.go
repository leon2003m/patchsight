package store

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"patchsight/internal/inventory"
)

// The daily snapshot of the container findings
// comes from digest_counts x the containers of each host: the rows equal the plain
// join of containers, image scans and image findings, and VerifyHistory is clean.
func TestSnapshotDailyContainersFromImageFacts(t *testing.T) {
	t.Parallel()
	s, _ := histClock(t, HistoryOptions{})
	ctx := context.Background()
	ctr := func(name, d string, scan bool) inventory.Container {
		c := inventory.Container{Name: name, ImageRef: "reg.example/app:1", ImageDigest: d}
		if scan {
			c.ScanRef = "reg.example/app@" + d
		}
		return c
	}
	d1, d2, d3 := "sha256:"+fmt.Sprintf("%064d", 1), "sha256:"+fmt.Sprintf("%064d", 2), "sha256:"+fmt.Sprintf("%064d", 3)
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{
		{Name: "h1", ZabbixID: "1", TenantID: "t1", ContainersKnown: true, Containers: []inventory.Container{ctr("a", d1, true), ctr("b", d1, true), ctr("c", d2, true), ctr("u", d3, false)}},
		{Name: "h2", ZabbixID: "2", TenantID: "t2", ContainersKnown: true, Containers: []inventory.Container{ctr("a", d1, true), ctr("f", d3, true)}},
		{Name: "h3", ZabbixID: "3"},
	}); err != nil {
		t.Fatal(err)
	}
	for d, fs := range map[string][]Finding{
		d1: {{Pkg: "z", Installed: "1", VulnID: "CVE-1", Severity: "CRITICAL", Status: "affected", AttackVector: "network", PrivRequired: "none", Impact: "code-exec"},
			{Pkg: "y", Installed: "1", VulnID: "CVE-2", Severity: "LOW", Status: "affected", FixedVersion: "2"}},
		d2: {{Pkg: "x", Installed: "1", VulnID: "CVE-3", Severity: "HIGH", Status: "affected", FixedVersion: "3"}},
	} {
		if err := s.SaveImageScan(ctx, d, "reg.example/app@"+d, "db", 0, fs); err != nil {
			t.Fatal(err)
		}
	}
	// a digest whose last scan failed hides its findings
	if err := s.SaveImageScan(ctx, d3, "reg.example/app@"+d3, "db", 0, []Finding{{Pkg: "w", Installed: "1", VulnID: "CVE-4", Severity: "HIGH", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveImageScanFailure(ctx, d3, "reg.example/app@"+d3, "boom"); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "world")
	if wrote, err := s.SnapshotDaily(ctx); err != nil || !wrote {
		t.Fatalf("snapshot: %v %v", wrote, err)
	}
	verifyEmpty(t, s, "after the snapshot")

	type row struct {
		host              string
		tier, sev, fix, n int
	}
	got, err := queryAll(ctx, s.db, `SELECT h.name, d.tier_rank, d.sevrank, d.hasfix, d.n FROM daily_host_counts d JOIN hist_hosts h ON h.id=d.host_id WHERE d.loc=1`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.host, &x.tier, &x.sev, &x.fix, &x.n) })
	if err != nil {
		t.Fatal(err)
	}
	want, err := queryAll(ctx, s.db, `SELECT c.host, i.tier_rank, i.sevrank, i.hasfix, COUNT(*) FROM containers c JOIN image_scans sc ON sc.digest=c.image_digest AND sc.ok=1
JOIN image_findings i ON i.digest=c.image_digest WHERE c.scan_ref<>'' GROUP BY 1,2,3,4`,
		func(r *sql.Rows, x *row) error { return r.Scan(&x.host, &x.tier, &x.sev, &x.fix, &x.n) })
	if err != nil {
		t.Fatal(err)
	}
	gm, wm := map[row]bool{}, map[row]bool{}
	for _, r := range got {
		gm[r] = true
	}
	for _, r := range want {
		wm[r] = true
	}
	if len(want) == 0 || len(gm) != len(wm) {
		t.Fatalf("container rows: %v, the join has %v", got, want)
	}
	for r := range wm {
		if !gm[r] {
			t.Errorf("missing container row %+v (have %v)", r, got)
		}
	}
	// h1 runs d1 twice: the critical finding counts twice there, once on h2; the failed digest counts nowhere
	if n := hcount(t, s, `SELECT SUM(n) FROM daily_host_counts d JOIN hist_hosts h ON h.id=d.host_id WHERE d.loc=1 AND h.name='h1' AND d.sevrank=0`); n != 2 {
		t.Errorf("h1 critical container findings: %d, want 2", n)
	}
	if n := hcount(t, s, `SELECT COALESCE(SUM(n),0) FROM daily_host_counts d JOIN hist_hosts h ON h.id=d.host_id WHERE d.loc=1 AND h.name='h2' AND d.sevrank=1`); n != 0 {
		t.Errorf("the failed digest counts on h2: %d", n)
	}
}
