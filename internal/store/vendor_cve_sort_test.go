package store

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

// cveSortFleet seeds hosts across tenants (and none) and OS families, each with per
// findings on CVE-2026-<n> of a pool of cves CVEs, and image findings on every third.
func cveSortFleet(t testing.TB, hosts, per, cves int) *Store {
	t.Helper()
	ctx := context.Background()
	s, err := Open(t.TempDir() + "/s.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	oses := []inventory.OS{{ID: "ubuntu", Version: "22.04"}, {ID: "ubuntu", Version: "24.04"}, {ID: "rhel", Version: "9.3"}, {ID: "debian", Version: "12"}}
	var snaps []HostSnapshot
	for i := 0; i < hosts; i++ {
		tenant := ""
		if i%5 != 4 {
			tenant = "t" + strconv.Itoa(i%3)
		}
		snaps = append(snaps, HostSnapshot{Name: "h" + strconv.Itoa(i), ZabbixID: strconv.Itoa(i), TenantID: tenant, OS: oses[i%len(oses)],
			Containers: []inventory.Container{{Name: "web", ImageRef: "r/web:1", ImageDigest: imgDig(1), ScanRef: "r/web@" + imgDig(1), State: "running"}}, ContainersKnown: true})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < hosts; i++ {
		var fs []Finding
		for j := 0; j < per; j++ {
			c := (i*7 + j*13) % cves
			pkg := "p" + strconv.Itoa((c+j)%40)
			fs = append(fs, Finding{Pkg: pkg, Installed: "1", SourceName: "src" + strconv.Itoa(c%25), SourceVersion: "1", VulnID: "CVE-2026-" + strconv.Itoa(c),
				Severity: "HIGH", Status: "affected", Title: "t", AttackVector: "network", Impact: "code-exec"})
		}
		if err := s.SaveScan(ctx, "h"+strconv.Itoa(i), "in", "db", fs); err != nil {
			t.Fatal(err)
		}
	}
	var imgf []Finding
	for c := 0; c < cves; c += 3 {
		imgf = append(imgf, Finding{Pkg: "libz", Installed: "1", VulnID: "CVE-2026-" + strconv.Itoa(c), Severity: "HIGH", Status: "affected", Title: "i", AttackVector: "network", Impact: "code-exec"})
	}
	if err := s.SaveImageScan(ctx, imgDig(1), "r/web@"+imgDig(1), "db", 0, imgf); err != nil {
		t.Fatal(err)
	}
	return s
}

// sortDump is finding_groups.vrank and the whole cve_sort as comparable text.
func sortDump(t testing.TB, s *Store) string {
	t.Helper()
	var b strings.Builder
	for _, q := range []string{
		`SELECT host||'|'||pkg||'|'||vuln_id||'|'||installed||'|'||vrank FROM finding_groups ORDER BY host,pkg,vuln_id,installed,ecosystem`,
		`SELECT sc||'|'||vuln_id||'|'||pkgs||'|'||pkg1||'|'||npk||'|'||vrank FROM cve_sort ORDER BY sc,vuln_id`,
	} {
		rs, err := s.db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		for rs.Next() {
			var x string
			if err := rs.Scan(&x); err != nil {
				t.Fatal(err)
			}
			b.WriteString(x + "\n")
		}
		_ = rs.Close()
		b.WriteString("--\n")
	}
	return b.String()
}

// rebuiltDump runs the full rebuild, then dumps the result.
func rebuiltDump(t testing.TB, s *Store) string {
	t.Helper()
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.rebuildSortData(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return sortDump(t, s)
}

// A sequence of per-CVE saves leaves the sort data equal to a full rebuild.
func TestSaveVendorCVEEqualsFullRebuild(t *testing.T) {
	t.Parallel()
	s := cveSortFleet(t, 24, 12, 30)
	ctx := context.Background()
	vv := func(src, rel, pkg string, c int, verdict string) VendorVerdict {
		return VendorVerdict{Source: src, Release: rel, Pkg: pkg, CVE: "CVE-2026-" + strconv.Itoa(c), Verdict: verdict}
	}
	steps := []struct {
		src  string
		cve  int
		rows []VendorVerdict
	}{
		{VendorUbuntu, 0, []VendorVerdict{vv(VendorUbuntu, "jammy", "src0", 0, VerdictWontFix), vv(VendorUbuntu, "noble", "src0", 0, VerdictNotAffected)}},
		{VendorUbuntu, 1, []VendorVerdict{vv(VendorUbuntu, "jammy", "p1", 1, VerdictNotAffected)}},
		{VendorRedHat, 2, []VendorVerdict{vv(VendorRedHat, "9", "src2", 2, VerdictWontFix)}},
		{VendorUbuntu, 0, nil}, // the verdicts go away again
		{VendorUbuntu, 3, nil}, // nothing to say
		{VendorUbuntu, 999, []VendorVerdict{vv(VendorUbuntu, "jammy", "x", 999, VerdictWontFix)}}, // no findings at all
		{VendorUbuntu, 1, []VendorVerdict{vv(VendorUbuntu, "jammy", "src1", 1, VerdictWontFix), vv(VendorUbuntu, "noble", "p1", 1, VerdictNotAffected)}},
	}
	for i, st := range steps {
		if err := s.SaveVendorCVE(ctx, st.src, "CVE-2026-"+strconv.Itoa(st.cve), st.rows); err != nil {
			t.Fatal(err)
		}
		got := sortDump(t, s)
		want := rebuiltDump(t, s)
		if got != want {
			t.Fatalf("step %d: the targeted update differs from the full rebuild\n%s", i, firstDiff(got, want))
		}
		verifyAggregates(t, s, fmt.Sprintf("step %d", i))
	}
	if !strings.Contains(sortDump(t, s), "|1\n") {
		t.Fatal("fixture has no ranked rows; the test proves nothing")
	}
}

func firstDiff(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return "got  " + x[i] + "\nwant " + y[i]
		}
	}
	return "length differs"
}

// BenchmarkSaveVendorCVE is one per-CVE save on a large fleet.
func BenchmarkSaveVendorCVE(b *testing.B) { benchSaveVendorCVE(b, false) }

// BenchmarkSaveVendorCVEFullRebuild is the same save with the full rebuild it did before.
func BenchmarkSaveVendorCVEFullRebuild(b *testing.B) { benchSaveVendorCVE(b, true) }

func benchSaveVendorCVE(b *testing.B, full bool) {
	s := cveSortFleet(b, 600, 500, 2400)
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c := "CVE-2026-" + strconv.Itoa(i%2400)
		rows := []VendorVerdict{{Source: VendorUbuntu, Release: "jammy", Pkg: "src" + strconv.Itoa(i%25), CVE: c, Verdict: VerdictWontFix}}
		if !full {
			if err := s.SaveVendorCVE(ctx, VendorUbuntu, c, rows); err != nil {
				b.Fatal(err)
			}
			continue
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM vendor_verdicts WHERE source=? AND cve=?`, VendorUbuntu, c); err != nil {
			b.Fatal(err)
		}
		if err := insertVerdicts(ctx, tx, rows); err != nil {
			b.Fatal(err)
		}
		if err := s.rebuildSortData(ctx, tx); err != nil {
			b.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			b.Fatal(err)
		}
	}
}
