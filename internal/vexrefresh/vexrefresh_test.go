package vexrefresh

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/vuln"
)

func fake(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { // #nosec G306
		t.Fatal(err)
	}
	return p
}

func TestRunSwapsInAndKeepsOldOnFailure(t *testing.T) {
	cache := t.TempDir()
	opts := Options{CacheDir: cache, VEX: vuln.VEXOptions{Enabled: true, Repo: true, RepoURLs: []string{"https://vex.example/hub"}}}
	// the fake takes --cache-dir from argv (the 6th word) and the config from $HOME
	good := fake(t, `test "$1 $2 $3" = "vex repo download" || exit 2
grep -q 'https://vex.example/hub' "$HOME/.trivy/vex/repository.yaml" || exit 3
mkdir -p "$6/vex/repositories/repo1" && echo '{}' > "$6/vex/repositories/repo1/index.json"`)
	opts.Binary = good
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "vex", "repositories", "repo1", "index.json")); err != nil {
		t.Fatal(err)
	}
	// a failing download keeps the old copy and leaves no temp dir
	opts.Binary = fake(t, `echo boom >&2; exit 1`)
	if err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err %v", err)
	}
	// a download without a vex dir is an error as well
	opts.Binary = fake(t, `exit 0`)
	if err := Run(context.Background(), opts); err == nil {
		t.Fatal("empty download accepted")
	}
	if _, err := os.Stat(filepath.Join(cache, "vex", "repositories", "repo1", "index.json")); err != nil {
		t.Errorf("old copy lost: %v", err)
	}
	if ents, _ := filepath.Glob(filepath.Join(cache, tmpPrefix+"*")); len(ents) != 0 {
		t.Errorf("temp dirs left: %v", ents)
	}
	// a second good run replaces the copy
	opts.Binary = good
	if err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cache, "vex.old")); err == nil {
		t.Error("aside copy left")
	}
}
