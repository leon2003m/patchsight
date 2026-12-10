package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenRefusesNewerSchema(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "n.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO schema_migrations(name, applied_at) VALUES ('9999_future.sql', 'x')`); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	if s2, err := Open(p); err == nil {
		_ = s2.Close()
		t.Fatal("opened a database migrated by a newer version")
	} else if !strings.Contains(err.Error(), "9999_future.sql") {
		t.Fatalf("error does not name the migration: %v", err)
	}
}

func TestOpenReopensOwnSchema(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "o.db")
	for i := 0; i < 2; i++ {
		s, err := Open(p)
		if err != nil {
			t.Fatalf("open %d: %v", i, err)
		}
		_ = s.Close()
	}
}
