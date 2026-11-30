package dbrefresh

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fakeBoth mimics trivy for both downloads. vulnMeta/javaMeta: "" = that download fails,
// otherwise the metadata body written. Every call's args are appended to argsFile.
func fakeBoth(t *testing.T, vulnMeta, javaMeta string) (bin, argsFile string) {
	t.Helper()
	dir := t.TempDir()
	argsFile = filepath.Join(dir, "args")
	bin = filepath.Join(dir, "trivy")
	script := "#!/bin/sh\necho \"$@\" >> " + argsFile + "\nmode=db\n" +
		`while [ $# -gt 0 ]; do case "$1" in --cache-dir) c="$2";; --download-java-db-only) mode=java;; esac; shift; done
if [ $mode = java ]; then
` + body("java-db", "trivy-java.db", javaMeta) + "else\n" + body("db", "trivy.db", vulnMeta) + "fi\n"
	must(t, os.WriteFile(bin, []byte(script), 0o700)) // #nosec G306 -- test script
	return bin, argsFile
}

func body(dir, file, m string) string {
	if m == "" {
		return "echo boom >&2; exit 1\n"
	}
	return `mkdir -p "$c/` + dir + `" && echo newdb > "$c/` + dir + `/` + file + `" && cat > "$c/` + dir + `/metadata.json" <<'EOF'
` + m + "\nEOF\n"
}

func seedJava(t *testing.T, cache string, ts time.Time) {
	t.Helper()
	d := filepath.Join(cache, "java-db")
	must(t, os.MkdirAll(d, 0o750))
	must(t, os.WriteFile(filepath.Join(d, "trivy-java.db"), []byte("oldjava"), 0o600))
	must(t, os.WriteFile(filepath.Join(d, "metadata.json"), []byte(meta(ts)), 0o600))
}

func javaContent(t *testing.T, cache string) string {
	b, err := os.ReadFile(filepath.Join(cache, "java-db", "trivy-java.db"))
	must(t, err)
	return strings.TrimSpace(string(b))
}

func TestJavaDBFirstInstallAndArgs(t *testing.T) {
	cache := t.TempDir()
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache,
		ExtraArgs: []string{"--db-repository", "mirror.example/ghcr/trivy-db:2"}})
	if err != nil || res.JavaErr != nil || !res.JavaChanged || res.JavaOld != "" {
		t.Fatalf("res %+v err %v", res, err)
	}
	if javaContent(t, cache) != "newdb" || dbContent(t, cache) != "newdb" {
		t.Fatal("DBs not installed")
	}
	a, _ := os.ReadFile(argsFile)
	lines := strings.Split(strings.TrimSpace(string(a)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "--download-db-only") ||
		!strings.Contains(lines[1], "--download-java-db-only --no-progress --cache-dir") ||
		!strings.HasSuffix(lines[1], "--java-db-repository mirror.example/ghcr/trivy-java-db:1") {
		t.Fatalf("args: %q", lines)
	}
	ents, _ := os.ReadDir(cache)
	for _, e := range ents {
		if n := e.Name(); n != "db" && n != "java-db" && n != lockName {
			t.Errorf("leftover %s", n)
		}
	}
}

func TestJavaDBExplicitRepositoryWins(t *testing.T) {
	cache := t.TempDir()
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	_, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache,
		ExtraArgs:        []string{"--db-repository", "m/trivy-db:2"},
		JavaDBRepository: "other.example/jdb:1"})
	must(t, err)
	a, _ := os.ReadFile(argsFile)
	if !strings.Contains(string(a), "--java-db-repository other.example/jdb:1") || strings.Contains(string(a), "trivy-java-db") {
		t.Fatalf("args %s", a)
	}
}

func TestJavaDBFailureKeepsOldAndVulnStillRefreshed(t *testing.T) {
	cases := map[string]string{
		"trivy fails":  "",
		"garbage":      "not json",
		"no UpdatedAt": `{"Version":1}`,
		"older":        meta(base.Add(-time.Hour)),
	}
	for name, jm := range cases {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			seed(t, cache, base)
			seedJava(t, cache, base)
			bin, _ := fakeBoth(t, meta(base.Add(6*time.Hour)), jm)
			res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
			if err != nil || !res.Changed || dbContent(t, cache) != "newdb" {
				t.Fatalf("vuln DB must be refreshed: res %+v err %v", res, err)
			}
			if res.JavaErr == nil || res.JavaChanged || javaContent(t, cache) != "oldjava" {
				t.Fatalf("java: res %+v", res)
			}
			ents, _ := os.ReadDir(cache)
			for _, e := range ents {
				if n := e.Name(); n != "db" && n != "java-db" && n != lockName {
					t.Errorf("leftover %s", n)
				}
			}
		})
	}
}

func TestVulnFailureDoesNotBlockJava(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	bin, _ := fakeBoth(t, "", meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	if err == nil || dbContent(t, cache) != "olddb" {
		t.Fatalf("want vuln error, old kept: %v", err)
	}
	if res.JavaErr != nil || !res.JavaChanged || javaContent(t, cache) != "newdb" {
		t.Fatalf("java: %+v", res)
	}
}

func TestJavaDBNewerSwappedSameKept(t *testing.T) {
	cache := t.TempDir()
	seed(t, cache, base)
	seedJava(t, cache, base)
	bin, _ := fakeBoth(t, meta(base), meta(base.Add(time.Hour)))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	if !res.JavaChanged || javaContent(t, cache) != "newdb" {
		t.Fatalf("%+v", res)
	}
	bin, _ = fakeBoth(t, meta(base), meta(base.Add(time.Hour)))
	res, err = Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	must(t, err)
	if res.JavaChanged || res.JavaErr != nil {
		t.Fatalf("same version must be unchanged: %+v", res)
	}
}

func TestSkipJavaDB(t *testing.T) {
	cache := t.TempDir()
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache, SkipJavaDB: true})
	must(t, err)
	a, _ := os.ReadFile(argsFile)
	if !res.JavaSkipped || strings.Contains(string(a), "java") {
		t.Fatalf("%+v %s", res, a)
	}
	if _, err := os.Stat(filepath.Join(cache, "java-db")); err == nil {
		t.Fatal("java-db created")
	}
}

func TestDeriveJavaRepository(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{nil, ""},
		{[]string{"--db-repository", "h.example/ghcr/aquasecurity/trivy-db:2"}, "h.example/ghcr/aquasecurity/trivy-java-db:1"},
		{[]string{"--db-repository=h.example:5000/x/trivy-db"}, "h.example:5000/x/trivy-java-db:1"},
		{[]string{"--db-repository", "h.example/custom:2"}, ""},
	}
	for _, c := range cases {
		if got := DeriveJavaRepository(c.args); got != c.want {
			t.Errorf("%v: %q want %q", c.args, got, c.want)
		}
	}
	_ = reflect.DeepEqual
}
