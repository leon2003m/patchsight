package main

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"patchsight/internal/config"
)

func TestRunDBRefreshExitCodes(t *testing.T) {
	if code := runDBRefresh([]string{"-nope"}, io.Discard); code != 2 {
		t.Fatalf("bad flag: code %d", code)
	}
	if code := runDBRefresh([]string{"-trivy", "/nonexistent/trivy", "-skip-java-db", "-cache-dir", t.TempDir()}, io.Discard); code != 1 {
		t.Fatalf("trivy missing: code %d", code)
	}
}

// The command line shown in docs/RUNBOOK.md and deploy/compose.yaml must parse; trivy options go after "--".
func TestDBRefreshDocumentedArgs(t *testing.T) {
	doc := []string{"-trivy", "/usr/local/bin/trivy", "-cache-dir", "/data/trivy-cache", "--", "--db-repository", "harbor.example/ghcr/aquasecurity/trivy-db:2"}
	bin, cache, _, extra, _, _, _, ok := parseDBRefreshArgs(doc, io.Discard)
	if !ok || bin != "/usr/local/bin/trivy" || cache != "/data/trivy-cache" ||
		!reflect.DeepEqual(extra, []string{"--db-repository", "harbor.example/ghcr/aquasecurity/trivy-db:2"}) {
		t.Fatalf("documented line: ok=%v bin=%q cache=%q extra=%v", ok, bin, cache, extra)
	}
	// without "--" the trivy option is rejected, and the message names the "--" form
	var out strings.Builder
	if _, _, _, _, _, _, _, ok := parseDBRefreshArgs(doc[:4:4], io.Discard); !ok {
		t.Fatal("flags only must parse")
	}
	if code := runDBRefresh([]string{"-cache-dir", "/x", "--db-repository", "m"}, &out); code != 2 || !strings.Contains(out.String(), "-- --db-repository") {
		t.Errorf("code %d, output %q", code, out.String())
	}
}

// Without flags the refresh uses the scanner's defaults: it must write the cache the scanner reads.
func TestDBRefreshDefaultsAreTheScannerDefaults(t *testing.T) {
	bin, cache, _, _, _, _, _, ok := parseDBRefreshArgs(nil, io.Discard)
	if !ok || bin != config.DefaultTrivyBinary || cache != config.DefaultTrivyCacheDir {
		t.Fatalf("bin=%q cache=%q", bin, cache)
	}
}

// -if-missing leaves an existing DB alone: exit 0 without starting trivy (the binary here does not exist).
func TestDBRefreshIfMissingKeepsExistingDB(t *testing.T) {
	cache := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cache, "db"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "db", "trivy.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if code := runDBRefresh([]string{"-trivy", "/nonexistent/trivy", "-cache-dir", cache, "-if-missing"}, &out); code != 0 {
		t.Fatalf("code %d, output %q", code, out.String())
	}
}
