package dbrefresh

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/vuln"
)

// fakeTrivy writes a shell script that mimics `trivy image --download-db-only --cache-dir X`.
// mode: "ok" writes a DB with the given metadata body, "fail" exits 1.
func fakeTrivy(t *testing.T, mode, meta string) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	bin = filepath.Join(dir, "trivy")
	script := "#!/bin/sh\necho \"$@\" >> " + argsFile + "\n"
	if mode == "fail" {
		script += "echo boom >&2\nexit 1\n"
	} else {
		script += `while [ $# -gt 0 ]; do [ "$1" = "--cache-dir" ] && c="$2"; shift; done
mkdir -p "$c/db" && echo newdb > "$c/db/trivy.db" && cat > "$c/db/metadata.json" <<'EOF'
` + meta + "\nEOF\n"
	}
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- test script
		t.Fatal(err)
	}
	return bin, argsFile
}

func meta(ts time.Time) string {
	return `{"Version":2,"UpdatedAt":"` + ts.UTC().Format(time.RFC3339) + `"}`
}

func seed(t *testing.T, cache string, ts time.Time) {
	t.Helper()
	db := filepath.Join(cache, "db")
	if err := os.MkdirAll(db, 0o750); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(db, "trivy.db"), []byte("olddb"), 0o600))
	must(t, os.WriteFile(filepath.Join(db, "metadata.json"), []byte(meta(ts)), 0o600))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func dbContent(t *testing.T, cache string) string {
	b, err := os.ReadFile(filepath.Join(cache, "db", "trivy.db"))
	must(t, err)
	return strings.TrimSpace(string(b))
}

func noTemps(t *testing.T, cache string) {
	t.Helper()
	ents, _ := os.ReadDir(cache)
	for _, e := range ents {
		if e.Name() != "db" && e.Name() != lockName {
			t.Errorf("leftover in cache dir: %s", e.Name())
		}
	}
}

var base = time.Now().UTC().Truncate(time.Second).Add(-10 * time.Hour)

func TestNewerSwappedIn(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	bin, argsFile := fakeTrivy(t, "ok", meta(base.Add(6*time.Hour)))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache,
		ExtraArgs: []string{"--db-repository", "mirror.example/trivy-db:2"}})
	must(t, err)
	if !res.Changed || res.Old == res.New {
		t.Fatalf("result %+v", res)
	}
	if got := dbContent(t, cache); got != "newdb" {
		t.Fatalf("db content %q", got)
	}
	noTemps(t, cache)
	// The scanner side reads the new version.
	st := (&vuln.Trivy{CacheDir: cache}).DBStatus()
	if !st.Present || st.Version() != res.New {
		t.Fatalf("status %+v want %s", st, res.New)
	}
	args, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(args), "--db-repository mirror.example/trivy-db:2") ||
		!strings.Contains(string(args), "--download-db-only") {
		t.Fatalf("args not passed through: %s", args)
	}
}

func TestFirstInstallNoOldDB(t *testing.T) {
	cache := t.TempDir()
	bin, _ := fakeTrivy(t, "ok", meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	if !res.Changed || res.Old != "" {
		t.Fatalf("result %+v", res)
	}
	noTemps(t, cache)
}

func TestSameVersionUnchanged(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	bin, _ := fakeTrivy(t, "ok", meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	if res.Changed || res.Old != res.New {
		t.Fatalf("result %+v", res)
	}
	if dbContent(t, cache) != "olddb" {
		t.Fatal("old db replaced")
	}
	noTemps(t, cache)
}

func TestFailuresKeepOldDB(t *testing.T) {
	cases := map[string]struct{ mode, meta string }{
		"trivy fails":      {"fail", ""},
		"garbage metadata": {"ok", "not json"},
		"no UpdatedAt":     {"ok", `{"Version":2}`},
		"older":            {"ok", meta(base.Add(-time.Hour))},
		"future":           {"ok", meta(time.Now().Add(100 * time.Hour))},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			seed(t, cache, base)
			bin, _ := fakeTrivy(t, c.mode, c.meta)
			if _, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache}); err == nil {
				t.Fatal("want error")
			}
			if dbContent(t, cache) != "olddb" {
				t.Fatal("old db replaced")
			}
			if v := (&vuln.Trivy{CacheDir: cache}).DBStatus().Version(); v != base.Format(time.RFC3339) {
				t.Fatalf("version %s", v)
			}
			noTemps(t, cache)
		})
	}
}

func TestStaleTempDirRemoved(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	must(t, os.MkdirAll(filepath.Join(cache, tmpPrefix+"dead", "db"), 0o750))
	bin, _ := fakeTrivy(t, "ok", meta(base))
	_, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	noTemps(t, cache)
}

func TestSwapFallbackWithoutExchange(t *testing.T) {
	old := exchangeFn
	exchangeFn = func(a, b string) error { return os.ErrInvalid }
	defer func() { exchangeFn = old }()
	cache := t.TempDir()
	seed(t, cache, base)
	bin, _ := fakeTrivy(t, "ok", meta(base.Add(time.Hour)))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	if !res.Changed || dbContent(t, cache) != "newdb" {
		t.Fatalf("%+v", res)
	}
	noTemps(t, cache)
}

// A second run while one holds the lock fails and leaves the first run's temp dir alone.
func TestSecondRunLockedKeepsPeerTempDir(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	unlock, err := lock(cache)
	must(t, err)
	peer := filepath.Join(cache, tmpPrefix+"peer", "db")
	must(t, os.MkdirAll(peer, 0o750))
	bin, argsFile := fakeTrivy(t, "ok", meta(base.Add(time.Hour)))
	_, err = Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked, got %v", err)
	}
	if _, err := os.Stat(peer); err != nil {
		t.Fatalf("peer temp dir touched: %v", err)
	}
	if _, err := os.Stat(argsFile); err == nil {
		t.Fatal("trivy was started although the lock was held")
	}
	if dbContent(t, cache) != "olddb" {
		t.Fatal("live DB changed")
	}
	unlock()
	// once the lock is free the run proceeds and cleans the dead peer's dir
	_, err = Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	noTemps(t, cache)
}

// A newer live DB that appears while the download runs is not replaced by the older download.
func TestNewerLiveDBAppearingDuringDownloadKept(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	bin := filepath.Join(t.TempDir(), "trivy")
	live := filepath.Join(cache, "db")
	script := "#!/bin/sh\n" +
		// a concurrent writer installs a newer live DB while this download is running
		"printf 'v3db' > " + live + "/trivy.db\n" +
		"printf '%s' '" + meta(base.Add(5*time.Hour)) + "' > " + live + "/metadata.json\n" +
		`while [ $# -gt 0 ]; do [ "$1" = "--cache-dir" ] && c="$2"; shift; done
mkdir -p "$c/db" && echo v2db > "$c/db/trivy.db"
printf '%s' '` + meta(base.Add(2*time.Hour)) + `' > "$c/db/metadata.json"
`
	must(t, os.WriteFile(bin, []byte(script), 0o700)) // #nosec G306 -- test script
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	if err == nil || res.Changed {
		t.Fatalf("older download replaced a newer live DB: %+v %v", res, err)
	}
	if got := dbContent(t, cache); got != "v3db" {
		t.Fatalf("live DB %q", got)
	}
	noTemps(t, cache)
}

// A scanner that opened the old trivy.db before the swap keeps reading it.
func TestOpenHandleSurvivesSwap(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	f, err := os.Open(filepath.Join(cache, "db", "trivy.db"))
	must(t, err)
	defer f.Close()
	bin, _ := fakeTrivy(t, "ok", meta(base.Add(time.Hour)))
	if _, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache}); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err := f.Read(b); err != nil || string(b) != "olddb" {
		t.Fatalf("read %q %v", b, err)
	}
}

// The download child gets an explicit environment: no secrets of the parent process.
func TestChildEnvIsMinimal(t *testing.T) {
	cache := t.TempDir()
	dir := t.TempDir()
	envFile := filepath.Join(dir, "env")
	bin := filepath.Join(dir, "trivy")
	script := "#!/bin/sh\nenv > " + envFile + "\nexit 1\n"
	must(t, os.WriteFile(bin, []byte(script), 0o700)) // #nosec G306 -- test script
	t.Setenv("PATCHSIGHT_SEMAPHORE_TOKEN", "s3cret-token")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "s3cret-aws")
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	t.Setenv("no_proxy", "localhost")
	t.Setenv("TRIVY_USERNAME", "mirror-user")
	t.Setenv("SSL_CERT_DIR", "/etc/ssl/certs")
	if _, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache, SkipJavaDB: true}); err == nil {
		t.Fatal("fake trivy failed, Run must fail")
	}
	b, err := os.ReadFile(envFile)
	must(t, err)
	env := string(b)
	for _, bad := range []string{"s3cret-token", "s3cret-aws", "PATCHSIGHT_SEMAPHORE_TOKEN"} {
		if strings.Contains(env, bad) {
			t.Errorf("child env has %q:\n%s", bad, env)
		}
	}
	for _, want := range []string{"HTTPS_PROXY=http://proxy.example:3128", "no_proxy=localhost",
		"TRIVY_USERNAME=mirror-user", "SSL_CERT_DIR=/etc/ssl/certs", "TMPDIR=" + cache + "/" + tmpPrefix} {
		if !strings.Contains(env, want) {
			t.Errorf("child env lacks %q:\n%s", want, env)
		}
	}
}
