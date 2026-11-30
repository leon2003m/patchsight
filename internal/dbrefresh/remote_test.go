package dbrefresh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// No test may reach a real registry: the default probe fails, as an unreachable registry does.
func TestMain(m *testing.M) {
	probeFn = func(context.Context, *http.Client, string) (remote, error) {
		return remote{}, errors.New("no registry in tests")
	}
	os.Exit(m.Run())
}

// setProbe makes every probe return what *r holds at that time.
func setProbe(t *testing.T, r *remote) *int {
	t.Helper()
	calls := 0
	old := probeFn
	probeFn = func(context.Context, *http.Client, string) (remote, error) {
		calls++
		return *r, nil
	}
	t.Cleanup(func() { probeFn = old })
	return &calls
}

func setFree(t *testing.T, n uint64) {
	t.Helper()
	old := freeSpaceFn
	freeSpaceFn = func(string) (uint64, error) { return n, nil }
	t.Cleanup(func() { freeSpaceFn = old })
}

func javaDownloads(t *testing.T, argsFile string) int {
	t.Helper()
	b, _ := os.ReadFile(argsFile)
	return strings.Count(string(b), "--download-java-db-only")
}

func onlyDBs(t *testing.T, cache string) {
	t.Helper()
	ents, _ := os.ReadDir(cache)
	for _, e := range ents {
		if n := e.Name(); n != "db" && n != "java-db" && n != lockName {
			t.Errorf("leftover in cache dir: %s", n)
		}
	}
	ents, _ = os.ReadDir(filepath.Join(cache, "java-db"))
	for _, e := range ents {
		if n := e.Name(); n != "trivy-java.db" && n != "metadata.json" && n != sourceName {
			t.Errorf("leftover in java-db: %s", n)
		}
	}
}

const testRepo = "mirror.example/ghcr/aquasecurity/trivy-java-db:1"

func javaOpts(bin, cache string) Options {
	return Options{Binary: bin, CacheDir: cache, JavaDBRepository: testRepo}
}

// First install, then the same digest (no download), then a new digest (replaced).
func TestJavaDBSkipsDownloadWhenDigestUnchanged(t *testing.T) {
	cache := t.TempDir()
	rem := remote{digest: "sha256:aaa", size: 1000}
	probes := setProbe(t, &rem)

	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	res, err := Run(context.Background(), javaOpts(bin, cache))
	if err != nil || res.JavaErr != nil || !res.JavaChanged || res.JavaUnchanged || res.JavaOld != "" || res.JavaDigest != "sha256:aaa" {
		t.Fatalf("first install: res %+v err %v", res, err)
	}
	if javaContent(t, cache) != "newdb" || javaDownloads(t, argsFile) != 1 {
		t.Fatal("first install did not download the Java DB")
	}
	s, ok := readSource(filepath.Join(cache, "java-db"))
	if !ok || s.Digest != "sha256:aaa" || s.Repository != testRepo || !s.UpdatedAt.Equal(base) {
		t.Fatalf("source record: %+v %v", s, ok)
	}
	onlyDBs(t, cache)

	// same digest: success without a download, even with no free space at all
	setFree(t, 0)
	must(t, os.WriteFile(filepath.Join(cache, "java-db", "trivy-java.db"), []byte("installed"), 0o600))
	bin, argsFile = fakeBoth(t, meta(base), meta(base.Add(time.Hour)))
	res, err = Run(context.Background(), javaOpts(bin, cache))
	if err != nil || res.JavaErr != nil || !res.JavaUnchanged || res.JavaChanged || res.JavaNew != res.JavaOld || res.JavaOld == "" {
		t.Fatalf("unchanged: res %+v err %v", res, err)
	}
	if n := javaDownloads(t, argsFile); n != 0 || javaContent(t, cache) != "installed" {
		t.Fatalf("unchanged remote: %d downloads", n)
	}
	onlyDBs(t, cache)

	// new digest: downloaded and swapped in, the record follows
	setFree(t, 1<<40)
	rem.digest = "sha256:bbb"
	exchanged := 0
	oldEx := exchangeFn
	exchangeFn = func(a, b string) error { exchanged++; return oldEx(a, b) }
	t.Cleanup(func() { exchangeFn = oldEx })
	res, err = Run(context.Background(), javaOpts(bin, cache))
	if err != nil || res.JavaErr != nil || !res.JavaChanged || res.JavaUnchanged {
		t.Fatalf("new digest: res %+v err %v", res, err)
	}
	if javaContent(t, cache) != "newdb" || javaDownloads(t, argsFile) != 1 || exchanged != 1 { // java-db/ only: the vulnerability DB did not change
		t.Fatalf("new digest: not replaced (exchanges %d)", exchanged)
	}
	if s, _ := readSource(filepath.Join(cache, "java-db")); s.Digest != "sha256:bbb" || !s.UpdatedAt.Equal(base.Add(time.Hour)) {
		t.Fatalf("source record after replace: %+v", s)
	}
	onlyDBs(t, cache)
	if *probes != 3 {
		t.Errorf("probes: %d", *probes)
	}
}

func TestJavaDBTooLittleDiskFailsEarly(t *testing.T) {
	for _, installed := range []bool{true, false} {
		t.Run(fmt.Sprint("installed=", installed), func(t *testing.T) {
			cache := t.TempDir()
			seed(t, cache, base)
			if installed {
				seedJava(t, cache, base)
			}
			rem := remote{digest: "sha256:new", size: 1 << 30}
			setProbe(t, &rem)
			setFree(t, 1<<30) // the archive alone would fit, the extracted DB would not
			bin, argsFile := fakeBoth(t, meta(base.Add(6*time.Hour)), meta(base.Add(time.Hour)))
			res, err := Run(context.Background(), javaOpts(bin, cache))
			if err != nil || !res.Changed {
				t.Fatalf("vuln DB must still refresh: %+v %v", res, err)
			}
			var ns *NoSpaceError
			if !errors.As(res.JavaErr, &ns) || ns.Available != 1<<30 || ns.Need <= 1<<30 || res.JavaChanged {
				t.Fatalf("want NoSpaceError, got %+v", res)
			}
			msg := res.JavaErr.Error()
			if !strings.Contains(msg, fmt.Sprint(ns.Need)+" bytes") || !strings.Contains(msg, "available 1073741824 bytes") {
				t.Errorf("message must name both byte counts: %s", msg)
			}
			if javaDownloads(t, argsFile) != 0 {
				t.Error("download started although the disk is too small")
			}
			if installed {
				if javaContent(t, cache) != "oldjava" {
					t.Error("old Java DB changed")
				}
				if _, ok := readSource(filepath.Join(cache, "java-db")); ok {
					t.Error("source recorded without a download")
				}
			} else if _, err := os.Stat(filepath.Join(cache, "java-db")); err == nil {
				t.Error("java-db created")
			}
			onlyDBs(t, cache)
		})
	}
}

// A failed download leaves nothing behind: no temp dir, no partial archive, old DB intact.
func TestJavaDBFailedDownloadLeavesNoPartialFiles(t *testing.T) {
	cache := t.TempDir()
	seedJava(t, cache, base)
	rem := remote{digest: "sha256:new", size: 10}
	setProbe(t, &rem)
	dir := t.TempDir()
	bin := filepath.Join(dir, "trivy")
	// writes a partial archive into TMPDIR and a partial DB into the cache dir, then fails
	script := `#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in --cache-dir) c="$2";; --download-java-db-only) j=1;; esac; shift; done
if [ -n "$j" ]; then echo part > "$TMPDIR/javadb.tar.gz"; mkdir -p "$c/java-db"; echo part > "$c/java-db/trivy-java.db"; echo "no space left on device" >&2; exit 1; fi
mkdir -p "$c/db" && echo newdb > "$c/db/trivy.db" && cat > "$c/db/metadata.json" <<'EOF'
` + meta(base) + "\nEOF\n"
	must(t, os.WriteFile(bin, []byte(script), 0o700)) // #nosec G306 -- test script
	res, err := Run(context.Background(), javaOpts(bin, cache))
	must(t, err)
	if res.JavaErr == nil || !strings.Contains(res.JavaErr.Error(), "no space left on device") || javaContent(t, cache) != "oldjava" {
		t.Fatalf("%+v", res)
	}
	onlyDBs(t, cache)
}

// The remote has a new digest but the same DB (re-push, or a DB installed before the record
// existed): nothing is swapped, the digest is recorded, the next run needs no download.
func TestJavaDBSameDBNewDigestIsRecorded(t *testing.T) {
	cache := t.TempDir()
	seedJava(t, cache, base)
	rem := remote{digest: "sha256:aaa", size: 10}
	setProbe(t, &rem)
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	res, err := Run(context.Background(), javaOpts(bin, cache))
	if err != nil || res.JavaErr != nil || res.JavaChanged || res.JavaUnchanged || javaContent(t, cache) != "oldjava" {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = Run(context.Background(), javaOpts(bin, cache))
	if err != nil || !res.JavaUnchanged || javaDownloads(t, argsFile) != 1 {
		t.Fatalf("second run must not download: %+v %v", res, err)
	}
	onlyDBs(t, cache)
}

// The record counts only for the DB it was written for and for the same repository.
func TestJavaDBStaleRecordIsIgnored(t *testing.T) {
	for name, s := range map[string]source{
		"other DB":         {Repository: testRepo, Digest: "sha256:aaa", UpdatedAt: base.Add(-time.Hour)},
		"other repository": {Repository: "other.example/trivy-java-db:1", Digest: "sha256:aaa", UpdatedAt: base},
	} {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			seedJava(t, cache, base)
			must(t, writeSource(filepath.Join(cache, "java-db"), s))
			rem := remote{digest: "sha256:aaa", size: 10}
			setProbe(t, &rem)
			bin, argsFile := fakeBoth(t, meta(base), meta(base.Add(time.Hour)))
			res, err := Run(context.Background(), javaOpts(bin, cache))
			if err != nil || res.JavaUnchanged || !res.JavaChanged || javaDownloads(t, argsFile) != 1 {
				t.Fatalf("%+v %v", res, err)
			}
		})
	}
}

// A DB from before the record existed is taken as the remote artifact only when Trivy
// downloaded it after the artifact was published.
func TestJavaDBAdoptsInstalledDB(t *testing.T) {
	published := base.Add(time.Hour)
	for name, c := range map[string]struct {
		downloaded time.Time
		adopt      bool
	}{
		"downloaded after publish":  {published.Add(time.Hour), true},
		"downloaded before publish": {published.Add(-time.Minute), false},
	} {
		t.Run(name, func(t *testing.T) {
			cache := t.TempDir()
			seedJava(t, cache, base)
			must(t, os.WriteFile(filepath.Join(cache, "java-db", "metadata.json"), []byte(`{"Version":1,"UpdatedAt":"`+
				base.Format(time.RFC3339)+`","DownloadedAt":"`+c.downloaded.Format(time.RFC3339)+`"}`), 0o600))
			rem := remote{digest: "sha256:aaa", size: 10, created: published}
			setProbe(t, &rem)
			bin, argsFile := fakeBoth(t, meta(base), meta(base.Add(2*time.Hour)))
			res, err := Run(context.Background(), javaOpts(bin, cache))
			must(t, err)
			if res.JavaErr != nil || res.JavaUnchanged != c.adopt || res.JavaChanged == c.adopt {
				t.Fatalf("%+v", res)
			}
			if n := javaDownloads(t, argsFile); (n == 0) != c.adopt {
				t.Fatalf("downloads: %d", n)
			}
			if s, ok := readSource(filepath.Join(cache, "java-db")); !ok || s.Digest != "sha256:aaa" {
				t.Fatalf("record: %+v %v", s, ok)
			}
		})
	}
}

// Without a configured repository the first default that answers is probed and downloaded.
func TestJavaDBDefaultRepositoryIsProbed(t *testing.T) {
	cache := t.TempDir()
	old := probeFn
	t.Cleanup(func() { probeFn = old })
	var asked []string
	probeFn = func(_ context.Context, _ *http.Client, ref string) (remote, error) {
		asked = append(asked, ref)
		if ref == defaultJavaRepositories[0] {
			return remote{}, errors.New("down")
		}
		return remote{digest: "sha256:aaa", size: 10}, nil
	}
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	if err != nil || res.JavaErr != nil || res.JavaProbeErr != nil || !res.JavaChanged {
		t.Fatalf("%+v %v", res, err)
	}
	a, _ := os.ReadFile(argsFile)
	if len(asked) != 2 || !strings.Contains(string(a), "--java-db-repository "+defaultJavaRepositories[1]) {
		t.Fatalf("asked %v args %s", asked, a)
	}
}

// An unreadable manifest is no reason to fail: the run downloads through trivy as before.
func TestJavaDBProbeFailureStillDownloads(t *testing.T) {
	cache := t.TempDir()
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	res, err := Run(context.Background(), Options{Binary: bin, CacheDir: cache})
	if err != nil || res.JavaErr != nil || res.JavaProbeErr == nil || !res.JavaChanged || javaDownloads(t, argsFile) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	a, _ := os.ReadFile(argsFile)
	if strings.Contains(string(a), "--java-db-repository") {
		t.Fatalf("no repository may be forced when the probe failed: %s", a)
	}
	if _, ok := readSource(filepath.Join(cache, "java-db")); ok {
		t.Error("record without a digest")
	}
}

func TestSpaceNeeded(t *testing.T) {
	const gib = 1 << 30
	cases := []struct {
		compressed, installed int64
		want                  uint64
	}{
		{0, 0, 0},                           // nothing known: no check
		{gib, 0, 3*gib + 3*gib/20 + 64<<20}, // first install: archive + 2x archive
		{gib, 2 * gib, gib + 2*gib + 2*gib/10 + (gib+2*gib+2*gib/10)/20 + 64<<20},
		{0, gib, gib + gib + gib/10 + (gib+gib+gib/10)/20 + 64<<20}, // no manifest
	}
	for _, c := range cases {
		if got := spaceNeeded(c.compressed, c.installed); got != c.want {
			t.Errorf("spaceNeeded(%d, %d) = %d, want %d", c.compressed, c.installed, got, c.want)
		}
	}
}

// fakeRegistry serves one manifest the way ghcr.io and Harbor do (version check, anonymous
// token, manifest). It fails the test on any other request, so on every blob request.
type fakeRegistry struct {
	srv       *httptest.Server
	manifest  string
	needToken bool
	challenge string // overrides the Bearer challenge
	manifests atomic.Int32
	tokens    atomic.Int32
}

func newFakeRegistry(t *testing.T, manifest string, needToken bool) *fakeRegistry {
	t.Helper()
	r := &fakeRegistry{manifest: manifest, needToken: needToken}
	r.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/token":
			r.tokens.Add(1)
			if q.Header.Get("Authorization") != "" || q.URL.Query().Get("scope") != "repository:proj/trivy-java-db:pull" || q.URL.Query().Get("service") != "reg" {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, `{"token":"anon-1"}`)
		case q.URL.Path == "/v2/" || q.URL.Path == "/v2/proj/trivy-java-db/manifests/1":
			ping := q.URL.Path == "/v2/"
			if !ping {
				r.manifests.Add(1)
			}
			if q.Method != http.MethodGet {
				t.Errorf("unexpected method %s", q.Method)
			}
			if a := q.Header.Get("Authorization"); a != "" && a != "Bearer anon-1" {
				t.Errorf("credentials sent: %q", a)
			}
			if r.needToken && q.Header.Get("Authorization") != "Bearer anon-1" {
				ch := r.challenge
				if ch == "" {
					ch = `Bearer realm="` + r.srv.URL + `/token",service="reg",scope="repository:proj/trivy-java-db:pull"`
				}
				w.Header().Set("WWW-Authenticate", ch)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if ping {
				return
			}
			if !strings.Contains(q.Header.Get("Accept"), "application/vnd.oci.image.manifest.v1+json") {
				http.Error(w, "accept", http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			fmt.Fprint(w, r.manifest)
		default:
			t.Errorf("unexpected request %s (a blob download?)", q.URL.Path)
			http.NotFound(w, q)
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *fakeRegistry) ref() string { return r.srv.Listener.Addr().String() + "/proj/trivy-java-db:1" }

const javaManifest = `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[{"mediaType":"application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip","digest":"sha256:ea1c","size":1004181796}],"annotations":{"org.opencontainers.image.created":"2026-11-22T00:58:59Z"}}`

func TestProbeRemote(t *testing.T) {
	sum := sha256.Sum256([]byte(javaManifest))
	want := "sha256:" + hex.EncodeToString(sum[:])
	for _, needToken := range []bool{false, true} {
		reg := newFakeRegistry(t, javaManifest, needToken)
		got, err := probeRemote(context.Background(), reg.srv.Client(), reg.ref())
		must(t, err)
		if got.digest != want || got.size != 1004181796 || !got.created.Equal(time.Date(2026, 11, 22, 0, 58, 59, 0, time.UTC)) {
			t.Fatalf("needToken=%v: %+v", needToken, got)
		}
		if wantTok := map[bool]int32{false: 0, true: 1}[needToken]; reg.tokens.Load() != wantTok {
			t.Errorf("needToken=%v: %d token requests", needToken, reg.tokens.Load())
		}
	}
}

func TestProbeRemoteErrors(t *testing.T) {
	cases := map[string]func(r *fakeRegistry) string{
		"login required": func(r *fakeRegistry) string { r.needToken, r.challenge = true, `Basic realm="x"`; return r.ref() },
		"plain http realm": func(r *fakeRegistry) string {
			r.needToken, r.challenge = true, `Bearer realm="http://127.0.0.1:1/token"`
			return r.ref()
		},
		"not found":     func(r *fakeRegistry) string { return r.srv.Listener.Addr().String() + "/proj/trivy-java-db:2" },
		"not json":      func(r *fakeRegistry) string { r.manifest = "<html>"; return r.ref() },
		"no layers":     func(r *fakeRegistry) string { r.manifest = `{"manifests":[]}`; return r.ref() },
		"bad reference": func(r *fakeRegistry) string { return "trivy-java-db" },
	}
	for name, prep := range cases {
		t.Run(name, func(t *testing.T) {
			reg := newFakeRegistry(t, javaManifest, false)
			ref := prep(reg)
			if name == "not found" {
				reg.srv.Config.Handler = http.NotFoundHandler()
			}
			if _, err := probeRemote(context.Background(), reg.srv.Client(), ref); err == nil {
				t.Fatal("want an error")
			}
			if reg.tokens.Load() != 0 {
				t.Error("token requested")
			}
		})
	}
}

// End to end with the real probe: one manifest request per run, no blob request, no second download.
func TestJavaDBSkipWithRegistry(t *testing.T) {
	old := probeFn
	probeFn = probeRemote
	t.Cleanup(func() { probeFn = old })
	reg := newFakeRegistry(t, javaManifest, true)
	cache := t.TempDir()
	bin, argsFile := fakeBoth(t, meta(base), meta(base))
	o := Options{Binary: bin, CacheDir: cache, JavaDBRepository: reg.ref(), HTTPClient: reg.srv.Client()}
	for run := 1; run <= 2; run++ {
		res, err := Run(context.Background(), o)
		if err != nil || res.JavaErr != nil || res.JavaProbeErr != nil || res.JavaUnchanged != (run == 2) {
			t.Fatalf("run %d: %+v %v", run, res, err)
		}
	}
	if javaDownloads(t, argsFile) != 1 || reg.manifests.Load() != 2 || reg.tokens.Load() != 2 {
		t.Fatalf("downloads %d, manifest requests %d, token requests %d", javaDownloads(t, argsFile), reg.manifests.Load(), reg.tokens.Load())
	}
}

func TestParseRef(t *testing.T) {
	ok := map[string][3]string{
		"ghcr.io/aquasecurity/trivy-java-db:1":              {"ghcr.io", "aquasecurity/trivy-java-db", "1"},
		"h.example:5000/x/trivy-java-db":                    {"h.example:5000", "x/trivy-java-db", "latest"},
		"localhost/jdb:1":                                   {"localhost", "jdb", "1"},
		"h.example/jdb:1@sha256:" + strings.Repeat("a", 64): {"h.example", "jdb", "sha256:" + strings.Repeat("a", 64)},
	}
	for ref, want := range ok {
		h, r, tg, err := parseRef(ref)
		if err != nil || [3]string{h, r, tg} != want {
			t.Errorf("%s: %q %q %q %v", ref, h, r, tg, err)
		}
	}
	for _, ref := range []string{"", "trivy-java-db:1", "aquasec/trivy-java-db:1", "h.example/../x:1", "h.example/x:1?y", "h.example/x@sha256:zz", "user@h.example/x:1", "h.example/x/:1"} {
		if _, _, _, err := parseRef(ref); err == nil {
			t.Errorf("%q must be rejected", ref)
		}
	}
}
