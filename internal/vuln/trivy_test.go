package vuln

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/trivy-ubuntu2404.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseResults(t *testing.T) {
	fs, rejected, err := ParseResults(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if rejected != 1 || len(fs) != 6 {
		t.Fatalf("rejected=%d findings=%d", rejected, len(fs))
	}
	if f := fs[0]; f.Status != "fixed" || f.FixedVersion == "" || f.Severity != "MEDIUM" || !strings.HasPrefix(f.URL, "https://") || f.Title == "" {
		t.Errorf("first: %+v", f)
	}
	if f := fs[2]; f.FixedVersion != "" || f.Status != "affected" {
		t.Errorf("unfixed: %+v", f)
	}
	last := fs[5] // bad severity, control chars, javascript: URL, long title
	if last.Severity != "UNKNOWN" || last.URL != "" || len([]rune(last.Title)) > maxTitleRunes || strings.ContainsAny(last.Title, "\x00") {
		t.Errorf("sanitising failed: %+v", last)
	}
	for _, bad := range []string{``, `[]`, `{"Results":[{"Vulnerabilities":"x"}]}`, `not json`} {
		if _, _, err := ParseResults([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// "null" results (nothing found) are fine.
	if fs, _, err := ParseResults([]byte(`{"Results":null}`)); err != nil || len(fs) != 0 {
		t.Errorf("empty report: %v %v", fs, err)
	}
}

// fakeTrivy writes a shell script standing in for the trivy binary.
func fakeTrivy(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trivy")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil { // #nosec G306
		t.Fatal(err)
	}
	return p
}

func TestScanRunsOffline(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fix, _ := filepath.Abs("testdata/trivy-ubuntu2404.json")
	bin := fakeTrivy(t, `printf '%s\n' "$@" > `+argsFile+`
env > `+argsFile+`.env
f=$(ls sbom.cdx.json) || exit 3
[ "$(stat -c %a "$f")" = 600 ] || exit 4
[ "$(grep -c CycloneDX "$f")" = 1 ] || exit 5
cat `+fix)
	tr := &Trivy{Binary: bin, CacheDir: "/cache/x", Timeout: 10 * time.Second}
	rep, err := tr.Scan(context.Background(), []byte(`{"bomFormat":"CycloneDX"}`))
	fs, rejected := rep.Findings, rep.Rejected
	if err != nil || len(fs) != 6 || rejected != 1 {
		t.Fatalf("%v %d %d", err, len(fs), rejected)
	}
	args, _ := os.ReadFile(argsFile)
	for _, want := range []string{"\nsbom\n", "--skip-db-update", "--offline-scan", "--format\njson", "--cache-dir\n/cache/x", "--scanners\nvuln"} {
		if !strings.Contains("\n"+string(args), want) {
			t.Errorf("argv lacks %q:\n%s", want, args)
		}
	}
	env, _ := os.ReadFile(argsFile + ".env")
	if strings.Contains(string(env), "PATH=") || strings.Contains(string(env), "TRIVY_") {
		t.Errorf("environment not cleared:\n%s", env)
	}
}

func TestScanFailures(t *testing.T) {
	ctx := context.Background()
	tr := &Trivy{CacheDir: "/c", Timeout: 10 * time.Second}

	tr.Binary = fakeTrivy(t, `echo "FATAL db missing" >&2; exit 1`)
	if _, err := tr.Scan(ctx, []byte("{}")); err == nil || !strings.Contains(err.Error(), "FATAL db missing") {
		t.Errorf("exit status: %v", err)
	}

	tr.Binary = fakeTrivy(t, `echo 'not json'`)
	if _, err := tr.Scan(ctx, []byte("{}")); err == nil {
		t.Error("garbage output accepted")
	}

	tr.Binary = fakeTrivy(t, `exec sleep 30`)
	tr.Timeout = 300 * time.Millisecond
	start := time.Now()
	if _, err := tr.Scan(ctx, []byte("{}")); err == nil || time.Since(start) > 10*time.Second {
		t.Errorf("timeout: %v after %v", err, time.Since(start))
	}

	tr.Timeout = 10 * time.Second

	tr.Binary = filepath.Join(t.TempDir(), "missing")
	if _, err := tr.Scan(ctx, []byte("{}")); err == nil {
		t.Error("missing binary")
	}
}

func TestDBStatus(t *testing.T) {
	cache := t.TempDir()
	now := time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)
	tr := &Trivy{CacheDir: cache, now: func() time.Time { return now }}
	if s := tr.DBStatus(); s.Present || !s.Stale || s.Version() != "" {
		t.Errorf("missing: %+v", s)
	}
	if err := os.MkdirAll(filepath.Join(cache, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(cache, "db", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("metadata.json", `{"Version":2,"UpdatedAt":"2026-11-06T13:00:00.5Z"}`)
	if s := tr.DBStatus(); s.Present {
		t.Error("metadata without trivy.db counted as present")
	}
	write("trivy.db", "x")
	if s := tr.DBStatus(); !s.Present || s.Stale || s.Version() != "2026-11-06T13:00:00Z" {
		t.Errorf("fresh: %+v", s)
	}
	write("metadata.json", `{"UpdatedAt":"2026-11-04T11:59:00Z"}`)
	if s := tr.DBStatus(); !s.Present || !s.Stale {
		t.Errorf("stale: %+v", s)
	}
	for _, bad := range []string{`{}`, `junk`, `{"UpdatedAt":"yesterday"}`, `{"UpdatedAt":"2026-11-07T00:00:00Z","x":"` + strings.Repeat("a", MaxMetadataBytes) + `"}`} {
		write("metadata.json", bad)
		if s := tr.DBStatus(); s.Present {
			t.Errorf("accepted %.40q", bad)
		}
	}
}

func TestParseResultsMultipleFixedVersions(t *testing.T) {
	raw := `{"Results":[{"Vulnerabilities":[
	 {"VulnerabilityID":"CVE-2024-1","PkgName":"a","InstalledVersion":"1.0","FixedVersion":"1.1, 2.0.3","Status":"fixed","Severity":"HIGH"},
	 {"VulnerabilityID":"CVE-2024-2","PkgName":"b","InstalledVersion":"1.0","FixedVersion":"1.1,,x y","Status":"fixed","Severity":"HIGH"}]}]}`
	got, rej, err := ParseResults([]byte(raw))
	if err != nil || rej != 1 || len(got) != 1 || got[0].FixedVersion != "1.1, 2.0.3" {
		t.Fatalf("got %+v rej=%d err=%v", got, rej, err)
	}
}
