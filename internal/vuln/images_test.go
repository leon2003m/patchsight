package vuln

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/secret"
	"patchsight/internal/store"
)

const (
	testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testRef    = "registry:5000/demo@" + testDigest
)

func TestScanImageArgvAndEnv(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fix, _ := filepath.Abs("testdata/trivy-ubuntu2404.json")
	bin := fakeTrivy(t, `printf '%s\n' "$@" > `+argsFile+`
env > `+argsFile+`.env
cat `+fix)
	tr := &Trivy{Binary: bin, CacheDir: "/cache/x", Timeout: 10 * time.Second}
	auth := ImageAuth{Username: "robot", Password: secret.New("hunter2-secret"), AllowHTTP: true, CredentialRegistry: "registry:5000"}
	rep, err := tr.ScanImage(context.Background(), testRef, auth)
	fs := rep.Findings
	if err != nil || len(fs) == 0 {
		t.Fatalf("%v %d", err, len(fs))
	}
	args, _ := os.ReadFile(argsFile)
	got := "\n" + string(args)
	for _, want := range []string{"\nimage\n", "--image-src\nremote", "--cache-backend\nmemory", "--skip-db-update", "--offline-scan",
		"--cache-dir\n/cache/x", "--scanners\nvuln", "--insecure", "\n" + testRef + "\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("argv lacks %q:\n%s", want, args)
		}
	}
	if strings.Contains(got, "hunter2") || strings.Contains(got, "robot") {
		t.Errorf("credentials in argv:\n%s", args)
	}
	env, _ := os.ReadFile(argsFile + ".env")
	if !strings.Contains(string(env), "TRIVY_USERNAME=robot") || !strings.Contains(string(env), "TRIVY_PASSWORD=hunter2-secret") {
		t.Errorf("credentials not in env:\n%s", env)
	}
	if strings.Contains(string(env), "PATH=") {
		t.Errorf("environment not cleared:\n%s", env)
	}

	// Without credentials and without allow_http: no TRIVY_* env, no --insecure.
	if _, err := tr.ScanImage(context.Background(), testRef, ImageAuth{}); err != nil {
		t.Fatal(err)
	}
	args, _ = os.ReadFile(argsFile)
	env, _ = os.ReadFile(argsFile + ".env")
	if strings.Contains(string(args), "--insecure") || strings.Contains(string(env), "TRIVY_") {
		t.Errorf("anonymous https scan must not carry insecure/credentials:\n%s\n%s", args, env)
	}
}

func TestScanImageRefusesUntrustedShapes(t *testing.T) {
	tr := &Trivy{Binary: fakeTrivy(t, `exit 0`), CacheDir: "/c", Timeout: time.Second}
	for _, ref := range []string{"", "demo:latest", "registry:5000/demo:1.0", "--insecure", "registry:5000/Demo@" + testDigest,
		"registry:5000/demo@sha256:abc", "registry:5000/../x@" + testDigest, testRef + "\n", testRef + " --x", "registry:5000/demo:1@" + testDigest,
		"nginx@" + testDigest} {
		if _, err := tr.ScanImage(context.Background(), ref, ImageAuth{}); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("ref %q: %v", ref, err)
		}
	}
}

func TestScanImageFailureHidesPassword(t *testing.T) {
	tr := &Trivy{Binary: fakeTrivy(t, `echo "FATAL unauthorized" >&2; exit 1`), CacheDir: "/c", Timeout: 10 * time.Second}
	_, err := tr.ScanImage(context.Background(), testRef, ImageAuth{Username: "u", Password: secret.New("pw-secret")})
	if err == nil || !strings.Contains(err.Error(), "unauthorized") || strings.Contains(err.Error(), "pw-secret") {
		t.Errorf("%v", err)
	}
}

func TestParseImageResultsLanguagePackages(t *testing.T) {
	raw := `{"Results":[{"Vulnerabilities":[
	 {"VulnerabilityID":"CVE-2023-1","PkgName":"golang.org/x/net","InstalledVersion":"v0.1.0","FixedVersion":"0.17.0","Status":"fixed","Severity":"HIGH"},
	 {"VulnerabilityID":"CVE-2023-2","PkgName":"@scope/pkg","InstalledVersion":"1.0.0","Status":"affected","Severity":"LOW"},
	 {"VulnerabilityID":"CVE-2023-3","PkgName":"evil name;rm","InstalledVersion":"1","Status":"affected","Severity":"LOW"}]}]}`
	rp, err := parseReport([]byte(raw), reImagePkg)
	fs, rejected := rp.Findings, rp.Rejected
	if err != nil || len(fs) != 2 || rejected != 1 {
		t.Fatalf("%v %d %d", err, len(fs), rejected)
	}
	// The host scan keeps its stricter package syntax.
	if fs, rejected, _ := ParseResults([]byte(raw)); len(fs) != 0 || rejected != 3 {
		t.Errorf("host parser accepted language package names: %d %d", len(fs), rejected)
	}
}

type fakeImages struct {
	db    DBStatus
	fail  map[string]bool
	calls []string
	out   []store.Finding
	// reports overrides the report of a ref; unknownRelease: the canary finds no data.
	reports        map[string]Report
	unknownRelease bool
}

func (f *fakeImages) DBStatus() DBStatus { return f.db }
func (f *fakeImages) ReleaseKnown(_ context.Context, family, version string) (bool, error) {
	return !f.unknownRelease, nil
}
func (f *fakeImages) ScanImage(_ context.Context, ref string) (Report, error) {
	f.calls = append(f.calls, ref)
	if f.fail[ref] {
		return Report{}, errors.New("manifest unknown")
	}
	if r, ok := f.reports[ref]; ok {
		return r, nil
	}
	return Report{Findings: f.out, OSFamily: "debian", OSName: "12", Sections: 1}, nil
}

func digest(c byte) string { return "sha256:" + strings.Repeat(string(c), 64) }

func TestImageScannerCachingAndFailures(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clock := time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return clock })
	ctx := context.Background()
	ctr := func(name string, c byte) inventory.Container {
		return inventory.Container{Name: name, ImageRef: "registry:5000/" + name + ":1", ImageDigest: digest(c), State: "running",
			ScanRef: "registry:5000/" + name + "@" + digest(c)}
	}
	snap := store.HostSnapshot{Name: "h", ZabbixID: "1", ContainersKnown: true,
		Containers: []inventory.Container{ctr("good", 'a'), ctr("twin", 'a'), ctr("bad", 'b'),
			{Name: "local", ImageRef: "x:1", State: "running", SkipReason: "no digest"}}}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: clock.Add(-time.Hour)},
		fail: map[string]bool{"registry:5000/bad@" + digest('b'): true},
		out:  []store.Finding{{Pkg: "musl", Installed: "1", VulnID: "CVE-1", Severity: "HIGH", Status: "affected"}}}
	sc := &ImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), now: func() time.Time { return clock }}

	sc.Once(ctx)
	if len(eng.calls) != 2 { // two distinct digests; "twin" shares one, "local" is skipped
		t.Fatalf("calls: %v", eng.calls)
	}
	d, _, _ := st.GetHost(ctx, "h")
	for _, v := range d.ContainerViews {
		switch v.Name {
		case "good", "twin":
			if v.Scan != store.ImageScanned || v.Total != 1 {
				t.Errorf("%s: %+v", v.Name, v)
			}
		case "bad":
			if v.Scan != store.ImageFailed || !strings.Contains(v.Reason, "manifest unknown") || !strings.Contains(v.Reason, NotFoundPrefix) {
				t.Errorf("bad: %+v", v)
			}
		case "local":
			if v.Scan != store.ImageSkipped {
				t.Errorf("local: %+v", v)
			}
		}
	}

	// Same digest + same DB version: no rescan. The failed image waits for retryAfter.
	eng.calls = nil
	clock = clock.Add(5 * time.Minute)
	sc.Once(ctx)
	if len(eng.calls) != 0 {
		t.Fatalf("rescanned within retry window / unchanged DB: %v", eng.calls)
	}
	// "manifest unknown" = digest not at the registry: not retried after
	// retryAfter, only after notFoundRetryAfter.
	clock = clock.Add(retryAfter)
	sc.Once(ctx)
	if len(eng.calls) != 0 {
		t.Fatalf("not-found image retried after retryAfter: %v", eng.calls)
	}
	clock = clock.Add(notFoundRetryAfter)
	delete(eng.fail, "registry:5000/bad@"+digest('b'))
	sc.Once(ctx)
	if len(eng.calls) != 1 || !strings.Contains(eng.calls[0], "/bad@") {
		t.Fatalf("failed image not retried: %v", eng.calls)
	}

	// New DB version: everything is scanned again.
	eng.calls = nil
	eng.db.UpdatedAt = clock
	sc.Once(ctx)
	if len(eng.calls) != 2 {
		t.Fatalf("DB change must rescan: %v", eng.calls)
	}

	// No DB: nothing runs.
	eng.calls = nil
	eng.db = DBStatus{}
	sc.Once(ctx)
	if len(eng.calls) != 0 {
		t.Fatal("scanned without DB")
	}
}

func TestImageScannerBoundedPerPass(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var cs []inventory.Container
	for i := 0; i < maxImagesPerPass+3; i++ {
		d := digest(byte('a' + i))
		cs = append(cs, inventory.Container{Name: "c" + string(rune('a'+i)), ImageDigest: d, State: "running", ScanRef: "r.example/x@" + d})
	}
	if err := st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "h", ZabbixID: "1", ContainersKnown: true, Containers: cs}}); err != nil {
		t.Fatal(err)
	}
	eng := &fakeImages{db: DBStatus{Present: true, UpdatedAt: time.Now()}}
	sc := &ImageScanner{Engine: eng, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	sc.Once(context.Background())
	if len(eng.calls) != maxImagesPerPass {
		t.Fatalf("pass scanned %d images", len(eng.calls))
	}
	sc.Once(context.Background()) // the rest follows in the next pass, never the same image twice
	if len(eng.calls) != maxImagesPerPass+3 {
		t.Fatalf("second pass: %d", len(eng.calls))
	}
}

func TestIsNotFound(t *testing.T) {
	for e, want := range map[string]bool{
		"MANIFEST_UNKNOWN: manifest unknown":               true,
		"GET https://h/v2/x/manifests/sha256:1: NOT_FOUND": true,
		"unauthorized: authentication required":            false,
		"context deadline exceeded":                        false,
		HarborPolicyViolation + " NOT_FOUND":               false,
	} {
		if got := IsNotFound(errors.New(e)); got != want {
			t.Errorf("%q: %v", e, got)
		}
	}
	if IsNotFound(nil) {
		t.Error("nil")
	}
}

func TestScanImageCredentialOnlyForCredentialRegistry(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "env")
	fix, _ := filepath.Abs("testdata/trivy-ubuntu2404.json")
	bin := fakeTrivy(t, `env > `+envFile+`
cat `+fix)
	tr := &Trivy{Binary: bin, CacheDir: "/cache/x", Timeout: 10 * time.Second}
	auth := ImageAuth{Username: "robot", Password: secret.New("hunter2-secret"), CredentialRegistry: "other.example:443"}
	if _, err := tr.ScanImage(context.Background(), testRef, auth); err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(envFile)
	if strings.Contains(string(env), "TRIVY_USERNAME") || strings.Contains(string(env), "hunter2") {
		t.Errorf("credential sent to a registry that is not the credential registry:\n%s", env)
	}
}

func TestHarborCredentialOnlyForCredentialRegistry(t *testing.T) {
	hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "libssl3", "3.0.1-1", "3.0.2-1", "Critical"))}
	_, ref := hs.start(t)
	h := hbClient()
	h.Auth.CredentialRegistry = "harbor.other.example:443"
	if _, err := h.HarborReport(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	for _, a := range hs.auths {
		if a != ":" {
			t.Errorf("Basic auth sent to another registry: %q", a)
		}
	}
	hs.auths = nil
	if _, err := hbClient().HarborReport(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if len(hs.auths) == 0 || hs.auths[0] != "robot$pw:s3cret" {
		t.Errorf("credential registry got %q", hs.auths)
	}
}
