package store

import (
	"os"
	"testing"
)

// The migration makes only the "not in registry" failures due again.
func TestHarborMissingRetryMigration(t *testing.T) {
	t.Parallel()
	s, err := Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	const at = "2026-12-01T00:00:00Z"
	for _, r := range [][3]string{{"d1", "0", NotInRegistryPrefix + ": gone"}, {"d2", "0", "boom"}, {"d3", "1", ""}} {
		if _, err := s.db.Exec(`INSERT INTO image_scans(digest, ref, db_version, scanned_at, ok, error) VALUES (?, 'r', 'v', ?, ?, ?)`, r[0], at, r[1], r[2]); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile("migrations/0148_harbor_missing_retry.sql")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // idempotent
		if _, err := s.db.Exec(string(b)); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]string{}
	rows, err := s.db.Query(`SELECT digest, scanned_at FROM image_scans`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var d, a string
		_ = rows.Scan(&d, &a)
		got[d] = a
	}
	if got["d1"] != "1970-01-01T00:00:00Z" || got["d2"] != at || got["d3"] != at {
		t.Fatalf("%v", got)
	}
}
