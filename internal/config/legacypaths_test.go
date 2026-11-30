package config

import (
	"os"
	"path/filepath"
	"testing"
)

// The default db_path falls back to the old data/patchwarden.db when only that exists
// (legacy name, remove after migration); an explicit value always wins.
func TestDefaultDBPathLegacyFallback(t *testing.T) {
	t.Chdir(t.TempDir())
	var c Config
	c.applyDefaults()
	if c.DBPath != DefaultDBPath || len(c.Notes) != 0 {
		t.Fatalf("fresh install: %q %v", c.DBPath, c.Notes)
	}
	if err := os.Mkdir("data", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(LegacyDBPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c = Config{}
	c.applyDefaults()
	if c.DBPath != LegacyDBPath || len(c.Notes) != 1 {
		t.Fatalf("only the old file exists: %q %v", c.DBPath, c.Notes)
	}
	c = Config{DBPath: "elsewhere.db"}
	c.applyDefaults()
	if c.DBPath != "elsewhere.db" || len(c.Notes) != 0 {
		t.Fatalf("explicit value must win: %q %v", c.DBPath, c.Notes)
	}
	if err := os.WriteFile(DefaultDBPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c = Config{}
	c.applyDefaults()
	if c.DBPath != DefaultDBPath {
		t.Fatalf("both exist: the new one: %q", c.DBPath)
	}
}

func TestResolvePath(t *testing.T) {
	// Only the default path is ever redirected, and only to a legacy file that exists; the real
	// /etc paths are not touched by the test unless they exist on this machine.
	if p, _ := ResolvePath(filepath.Join(t.TempDir(), "x.toml")); filepath.Base(p) != "x.toml" {
		t.Fatalf("explicit path changed: %q", p)
	}
	p, note := ResolvePath(DefaultConfigPath)
	switch {
	case fileExists(DefaultConfigPath):
		if p != DefaultConfigPath || note != "" {
			t.Fatalf("%q %q", p, note)
		}
	case fileExists(LegacyConfigPath):
		if p != LegacyConfigPath || note == "" {
			t.Fatalf("%q %q", p, note)
		}
	default:
		if p != DefaultConfigPath || note != "" {
			t.Fatalf("%q %q", p, note)
		}
	}
}
