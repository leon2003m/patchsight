package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/config"
)

// Intent of the config path fallback: an install whose config only exists at the pre-rename
// /etc/patchwarden/config.toml never starts with a missing or default config. It is either
// loaded from the old file or refused with an error that names the new path.
func TestLegacyConfigPathNeverIgnored(t *testing.T) {
	dir := t.TempDir()
	oldDef, oldLeg := config.DefaultConfigPath, config.LegacyConfigPath
	t.Cleanup(func() { config.DefaultConfigPath, config.LegacyConfigPath = oldDef, oldLeg })
	config.DefaultConfigPath = filepath.Join(dir, "new", "config.toml")
	config.LegacyConfigPath = filepath.Join(dir, "old", "config.toml")
	t.Chdir(dir)

	if err := os.MkdirAll(filepath.Dir(config.LegacyConfigPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.LegacyConfigPath, []byte(`kill_switch_path = "/tmp/k"`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(config.DefaultConfigPath)
	if err != nil {
		if !strings.Contains(err.Error(), config.DefaultConfigPath) {
			t.Fatalf("error must name the new path: %v", err)
		}
	} else if cfg.KillSwitchPath != "/tmp/k" {
		t.Fatalf("loaded something else than the legacy file: %+v", cfg)
	}

	// An explicit path is never redirected.
	other := filepath.Join(dir, "other.toml")
	if err := os.WriteFile(other, []byte(`kill_switch_path = "/tmp/o"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig(other); err != nil || cfg.KillSwitchPath != "/tmp/o" {
		t.Fatalf("explicit path: %+v %v", cfg, err)
	}
	// The new file wins when both exist.
	if err := os.MkdirAll(filepath.Dir(config.DefaultConfigPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config.DefaultConfigPath, []byte(`kill_switch_path = "/tmp/n"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := loadConfig(config.DefaultConfigPath); err != nil || cfg.KillSwitchPath != "/tmp/n" {
		t.Fatalf("both exist: %+v %v", cfg, err)
	}
}
