package store

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func histVerifyClean(t *testing.T, s *Store) {
	t.Helper()
	bad, err := s.VerifyHistory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) != 0 {
		t.Fatalf("history violations: %v", bad)
	}
}

func langScan(clock time.Time, truncated bool, eco ...string) *inventory.LangScan {
	ls := &inventory.LangScan{GeneratedAt: clock, Truncated: truncated}
	for i := 0; i+1 < len(eco); i += 2 {
		ls.Packages = append(ls.Packages, inventory.LangPackage{Ecosystem: eco[i], Name: eco[i+1], Version: "1", Count: 1})
	}
	return ls
}

// A lang gap copies every ecosystem to pkg_last_good; the recovery must delete
// them all (composer is neither pypi nor npm).
func TestHistoryLangGapRecoveryLeavesNoLastGood(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	all := []string{"pypi", "a", "npm", "b", "composer", "c"}
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1"), Lang: langScan(*clock, false, all...)})
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1"), Lang: langScan(*clock, true, "pypi", "a")})
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_last_good`); n != 3 {
		t.Fatalf("last_good %d, want 3", n)
	}
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1"), Lang: langScan(*clock, false, all...)})
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_last_good`); n != 0 {
		t.Fatalf("last_good not cleaned: %d", n)
	}
	histVerifyClean(t, s)
}

// A composer package that did not change over a lang gap is no change at the
// recovery (the copy of the last good list holds it).
func TestHistoryLangGapNoPhantomComposerChange(t *testing.T) {
	t.Parallel()
	s, clock := histPkgStore(t, true)
	all := []string{"pypi", "a", "composer", "c"}
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1"), Lang: langScan(*clock, false, all...)})
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1"), Lang: langScan(*clock, true, "pypi", "a")})
	*clock = clock.Add(time.Hour)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1"), Lang: langScan(*clock, false, all...)})
	if n := histCount(t, s, `SELECT COUNT(*) FROM pkg_changes`); n != 0 {
		t.Fatalf("phantom changes after the gap: %d", n)
	}
	histVerifyClean(t, s)
}

// The migration removes orphan rows that an older build left behind.
func TestMigrationDropsOrphanLastGood(t *testing.T) {
	t.Parallel()
	s, _ := histPkgStore(t, true)
	mustSnap(t, s, HostSnapshot{Name: "h", ZabbixID: "1", Packages: debs("x", "1")})
	var id int64
	if err := s.db.QueryRow(`SELECT id FROM hist_hosts WHERE name='h'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO pkg_last_good VALUES (?, 'composer', 'c', '', '1', '')`, id); err != nil {
		t.Fatal(err)
	}
	if bad, _ := s.VerifyHistory(context.Background()); len(bad) == 0 {
		t.Fatal("orphan row not flagged")
	}
	b, err := migrationsFS.ReadFile("migrations/0147_pkg_last_good_orphans.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(string(b)); err != nil {
		t.Fatal(err)
	}
	histVerifyClean(t, s)
}
