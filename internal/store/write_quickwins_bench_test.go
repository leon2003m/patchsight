package store

import (
	"context"
	"strconv"
	"testing"
)

// benchPruneFleet seeds hosts x per finding rows with no host gone.
func benchPruneFleet(b *testing.B, hosts, per int) *Store {
	b.Helper()
	ctx := context.Background()
	s, err := Open(b.TempDir() + "/b.db")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	var snaps []HostSnapshot
	for i := 0; i < hosts; i++ {
		snaps = append(snaps, HostSnapshot{Name: "h" + strconv.Itoa(i), ZabbixID: strconv.Itoa(i)})
	}
	if err := s.ReplaceSnapshot(ctx, snaps); err != nil {
		b.Fatal(err)
	}
	for i := 0; i < hosts; i++ {
		var fs []Finding
		for j := 0; j < per; j++ {
			fs = append(fs, Finding{Pkg: "p" + strconv.Itoa(j%50), Installed: "1", VulnID: "CVE-" + strconv.Itoa(j), Severity: "HIGH", Status: "affected"})
		}
		if err := s.SaveScan(ctx, "h"+strconv.Itoa(i), "x", "db", fs); err != nil {
			b.Fatal(err)
		}
	}
	return s
}

// BenchmarkPruneScans is the per-minute call with nothing to prune.
func BenchmarkPruneScans(b *testing.B) {
	s := benchPruneFleet(b, 300, 300)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := s.PruneScans(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPruneScansOld runs the statements PruneScans consisted of before the
// by-name lookup (the reference for the numbers in docs/SCALE.md).
func BenchmarkPruneScansOld(b *testing.B) {
	s := benchPruneFleet(b, 300, 300)
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := loadGroupSnap(ctx, tx, `host NOT IN (SELECT name FROM hosts)`); err != nil {
			b.Fatal(err)
		}
		for _, q := range []string{
			`DELETE FROM findings WHERE host NOT IN (SELECT name FROM hosts)`,
			`DELETE FROM finding_groups WHERE host NOT IN (SELECT name FROM hosts)`,
			`DELETE FROM finding_group_counts WHERE host NOT IN (SELECT name FROM hosts)`,
			`DELETE FROM host_pkg_stats WHERE host NOT IN (SELECT name FROM hosts)`,
			`DELETE FROM scan_state WHERE host NOT IN (SELECT name FROM hosts)`,
			`DELETE FROM cve_descriptions WHERE vuln_id NOT IN (SELECT vuln_id FROM findings)`,
			`DELETE FROM cve_preconditions WHERE vuln_id NOT IN (SELECT vuln_id FROM findings)`,
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				b.Fatal(err)
			}
		}
		_ = tx.Rollback()
	}
}
