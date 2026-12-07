package config

import (
	"os"
	"strings"
	"testing"
)

// Intent of the db_path fallback: an install that only has the pre-rename database
// data/patchwarden.db never starts silently on a fresh empty data/patchsight.db. It either keeps
// the old file or refuses to load with an error that names the new path.
func TestLegacyDatabaseNeverReplacedByEmptyOne(t *testing.T) {
	const cfgText = `kill_switch_path = "/tmp/k"`
	load := func(extra string) (*Config, error) { return Load(write(t, cfgText+"\n"+extra)) }

	t.Chdir(t.TempDir())
	c, err := load("")
	if err != nil || c.DBPath != DefaultDBPath {
		t.Fatalf("fresh install: %v %v", c, err)
	}
	if err := os.Mkdir("data", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(LegacyDBPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = load("")
	if err == nil && c.DBPath != LegacyDBPath {
		t.Fatalf("legacy db present: started on %q", c.DBPath)
	}
	if err != nil && !strings.Contains(err.Error(), DefaultDBPath) {
		t.Fatalf("error must name the new path: %v", err)
	}
	c, err = load(`db_path = "elsewhere.db"`)
	if err != nil || c.DBPath != "elsewhere.db" {
		t.Fatalf("explicit db_path wins: %v %v", c, err)
	}
	if err := os.WriteFile(DefaultDBPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = load("")
	if err != nil || c.DBPath != DefaultDBPath {
		t.Fatalf("both exist: the new one: %v %v", c, err)
	}
}
