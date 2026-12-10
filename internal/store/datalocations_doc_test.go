package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDataLocationsDocListsEveryTable keeps docs/DATA-LOCATIONS.md in step with the schema: every table
// that the migrations create must be named in the document as `table`. The shadow tables of an FTS5
// index (package_search_data, ...) belong to their virtual table and are not listed on their own.
func TestDataLocationsDocListsEveryTable(t *testing.T) {
	t.Parallel()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	doc, err := os.ReadFile("../../docs/DATA-LOCATIONS.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	ctx := context.Background()
	var virtual []string
	vr, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE 'CREATE VIRTUAL TABLE%'`)
	if err != nil {
		t.Fatal(err)
	}
	for vr.Next() {
		var n string
		if err := vr.Scan(&n); err != nil {
			t.Fatal(err)
		}
		virtual = append(virtual, n)
	}
	vr.Close()
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	checked := 0
next:
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		for _, v := range virtual {
			if strings.HasPrefix(name, v+"_") {
				continue next
			}
		}
		checked++
		if !strings.Contains(text, "`"+name+"`") {
			t.Errorf("table %s is not named in docs/DATA-LOCATIONS.md", name)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if checked < 100 {
		t.Fatalf("only %d tables found: the check does not read the schema", checked)
	}
}
