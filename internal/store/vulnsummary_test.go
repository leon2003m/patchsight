package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func verifyAggregates(t *testing.T, s *Store, step string) {
	t.Helper()
	bad, err := s.VerifyAggregates(context.Background())
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	if len(bad) > 0 {
		t.Fatalf("%s: the derived tables differ from the rows:\n%s", step, strings.Join(bad, "\n"))
	}
}

func summaryRows(t *testing.T, s *Store, where string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM cve_agg WHERE ` + where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The derived tables of /vulns equal a recomputation from the rows after every
// kind of write.
func TestAggregatesEqualRecomputation(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	verifyAggregates(t, s, "after the world was built")
	if n := summaryRows(t, s, `sc='*'`); n == 0 {
		t.Fatal("no summary rows")
	}
	if summaryRows(t, s, `sc='a'`) == 0 || summaryRows(t, s, `sc='b'`) == 0 {
		t.Fatal("no per-tenant summary rows")
	}
	if summaryRows(t, s, `sc=''`) != 0 {
		t.Fatal("a row for hosts without a tenant: only the * scope may hold them")
	}

	// a rescan with findings removed, added and changed
	fs, _, err := s.ListFindings(ctx, "h00", "", 1000)
	if err != nil || len(fs) < 10 {
		t.Fatalf("h00 findings: %d %v", len(fs), err)
	}
	var keep []Finding
	for i, f := range fs {
		if i%3 != 0 {
			keep = append(keep, f)
		}
	}
	keep = append(keep, Finding{Pkg: "newpkg", Installed: "1", VulnID: "CVE-2030-0001", Severity: "CRITICAL", Status: "affected", Title: "new",
		AttackVector: "network", PrivRequired: "none", Impact: "code-exec", UserInteraction: "none", RemoteUnauth: true})
	if err := s.SaveScan(ctx, "h00", "x2", "db", keep); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "rescan with removals")

	// the image is scanned again: other findings, one CVE gone entirely
	dg := fmt.Sprintf("sha256:%064d", 1)
	if err := s.SaveImageScan(ctx, dg, "reg.example/team/app1@"+dg, "db2", 0, []Finding{
		{Pkg: "libx", Installed: "1", VulnID: "CVE-2030-0002", Severity: "HIGH", Status: "affected", Title: "img", AttackVector: "network", PrivRequired: "none", Impact: "dos", FixedVersion: "2"},
		{Pkg: "liby", Installed: "1", VulnID: "CVE-2026-0001", Severity: "LOW", Status: "affected", Title: "img", AttackVector: "local", PrivRequired: "low", Impact: "privesc"},
	}); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "image rescan")

	// a failed image scan removes the container rows of the digest
	dg2 := fmt.Sprintf("sha256:%064d", 2)
	if err := s.SaveImageScanFailure(ctx, dg2, "reg.example/team/app2@"+dg2, "boom"); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "image scan failure")
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM digest_counts WHERE digest=?`, dg2).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d count rows of the failed digest: %v", n, err)
	}

	// KEV and EPSS: replaced, then replaced with other content; and the floor moves
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0001", DateAdded: "2026-01-01", Ransomware: true}, {CVE: "CVE-2030-0002", DateAdded: "2026-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceEPSS(ctx, []EPSSRow{{CVE: "CVE-2026-0002", Score: 0.9}, {CVE: "CVE-2026-0003", Score: 0.001}, {CVE: "CVE-2026-0004", Score: 0.5}}, "d"); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "KEV and EPSS replaced")
	if err := s.ReplaceKEV(ctx, []KEVRow{{CVE: "CVE-2026-0004", DateAdded: "2026-01-01"}}, "d"); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "KEV replaced again")
	s.SetVEX(false, 0.4)
	verifyAggregates(t, s, "EPSS floor changed")

	// the inventory is replaced: a tenant changes, a host disappears, a container moves
	snaps := perfSnapshots(t, s)
	for i := range snaps {
		switch snaps[i].Name {
		case "h00":
			snaps[i].TenantID = "b" // a -> b
		case "h01":
			snaps[i].TenantID = "" // b -> none
		case "h02":
			snaps[i].Containers = snaps[i].Containers[:1] // fewer containers
		case "h03":
			snaps[i].Name = "h03-renamed"
		}
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "snapshot with tenant and container changes")
	if err := s.PruneScans(ctx); err != nil {
		t.Fatal(err)
	}
	verifyAggregates(t, s, "prune of gone hosts")

	// an assessment changes nothing in the base tables (it is applied when read)
	if _, err := s.AssessScoped(ctx, AllScope, "t@x", AssessInput{Host: "h04", VulnID: "CVE-2026-0010", State: AssessNotAffected, Justification: Justifications[0], Note: "n"}); err != nil {
		t.Fatalf("assess: %v", err)
	}
	verifyAggregates(t, s, "assessment")

	// the check itself notices a wrong row
	for _, q := range []string{
		`UPDATE cve_agg SET n=n+1 WHERE sc='*' AND vuln_id=(SELECT MIN(vuln_id) FROM cve_agg WHERE sc='*')`,
		`DELETE FROM digest_counts WHERE digest=(SELECT MIN(digest) FROM digest_counts)`,
		`UPDATE count_rollup SET n=n+1 WHERE sc='*' AND loc=1 AND n=(SELECT MAX(n) FROM count_rollup WHERE sc='*' AND loc=1)`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
		if bad, err := s.VerifyAggregates(ctx); err != nil || len(bad) == 0 {
			t.Fatalf("%s: not noticed (%v, %v)", q, bad, err)
		}
		if err := s.rebuildForTest(ctx); err != nil {
			t.Fatal(err)
		}
		verifyAggregates(t, s, "after the rebuild")
	}
}

func (s *Store) rebuildForTest(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.rebuildVulnSummary(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

// perfSnapshots reads the hosts of the store back as snapshots (names, tenants,
// containers; the packages are not needed by these tests).
func perfSnapshots(t *testing.T, s *Store) []HostSnapshot {
	t.Helper()
	ctx := context.Background()
	hs, err := queryAll(ctx, s.db, `SELECT name, zabbix_id, COALESCE(tenant_id,'') FROM hosts ORDER BY name`,
		func(r *sql.Rows, h *HostSnapshot) error { return r.Scan(&h.Name, &h.ZabbixID, &h.TenantID) })
	if err != nil {
		t.Fatal(err)
	}
	for i := range hs {
		cs, err := queryAll(ctx, s.db, `SELECT name,image_ref,image_digest,compose_project,state,scan_ref,skip_reason FROM containers WHERE host=? ORDER BY name`,
			func(r *sql.Rows, c *inventory.Container) error {
				return r.Scan(&c.Name, &c.ImageRef, &c.ImageDigest, &c.ComposeProject, &c.State, &c.ScanRef, &c.SkipReason)
			}, hs[i].Name)
		if err != nil {
			t.Fatal(err)
		}
		hs[i].Containers, hs[i].ContainersKnown = cs, len(cs) > 0
	}
	return hs
}

// A scope never reads another tenant's summary rows, and the rows of hosts
// without a tenant only through the * scope.
func TestSummaryTenantCopyFollowsHosts(t *testing.T) {
	t.Parallel()
	s := perfWorld(t)
	ctx := context.Background()
	// every row's sc is '*' or the tenant of at least one host that has that CVE
	rows, err := queryAll(ctx, s.db, `SELECT DISTINCT c.sc, c.vuln_id FROM cve_agg c WHERE c.sc<>'*' AND NOT EXISTS (
 SELECT 1 FROM hosts h WHERE h.tenant_id=c.sc AND (EXISTS (SELECT 1 FROM finding_groups g WHERE g.host=h.name AND g.vuln_id=c.vuln_id)
   OR EXISTS (SELECT 1 FROM containers ct JOIN image_scans sc ON sc.digest=ct.image_digest AND sc.ok=1 JOIN image_findings f ON f.digest=ct.image_digest
      WHERE ct.host=h.name AND ct.scan_ref<>'' AND f.vuln_id=c.vuln_id)))`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil || len(rows) != 0 {
		t.Fatalf("summary rows without a host of the tenant: %v %v", rows, err)
	}
	// and the other way round: every (tenant, CVE) of a tenant host has a row
	miss, err := queryAll(ctx, s.db, `SELECT DISTINCT h.tenant_id, g.vuln_id FROM finding_groups g JOIN hosts h ON h.name=g.host WHERE h.tenant_id IS NOT NULL AND h.tenant_id<>''
 AND NOT EXISTS (SELECT 1 FROM cve_agg c WHERE c.sc=h.tenant_id AND c.vuln_id=g.vuln_id)`,
		func(r *sql.Rows, x *[2]string) error { return r.Scan(&x[0], &x[1]) })
	if err != nil || len(miss) != 0 {
		t.Fatalf("tenant CVEs without a summary row: %v %v", miss, err)
	}
}
