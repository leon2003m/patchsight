package vuln

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const emptyReport = "echo '{\"Results\":null}'"

// An SBOM scan needs no network, so its flags are pinned exactly: dropping one
// of them would let trivy fetch the DB, the Java DB, or phone home.
func TestScanPinsOfflineFlags(t *testing.T) {
	argsFile := filepath.Join(t.TempDir(), "args")
	bin := fakeTrivy(t, `printf '%s\n' "$@" > `+argsFile+"\n"+emptyReport)
	tr := &Trivy{Binary: bin, CacheDir: "/cache/x", Timeout: 10 * time.Second}
	if _, err := tr.Scan(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(argsFile)
	args := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	// The last argument is the SBOM path in a private temp dir.
	want := []string{"sbom", "--config", "", "--quiet", "--format", "json", "--scanners", "vuln",
		"--skip-db-update", "--skip-java-db-update", "--offline-scan", "--skip-version-check",
		"--timeout", "10s", "--cache-dir", "/cache/x"}
	if len(args) != len(want)+1 || strings.Join(args[:len(want)], "\x00") != strings.Join(want, "\x00") ||
		!strings.HasSuffix(args[len(want)], "/sbom.cdx.json") {
		t.Errorf("sbom argv changed:\n%q", args)
	}
}

// No proxy setting of the PatchSight process, nor one smuggled in through the
// extra variables, may reach trivy; credentials still do.
func TestScanEnvCarriesNoProxy(t *testing.T) {
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"} {
		t.Setenv(k, "http://proxy.invalid:3128")
	}
	envFile := filepath.Join(t.TempDir(), "env")
	bin := fakeTrivy(t, "env > "+envFile+"\n"+emptyReport)
	tr := &Trivy{Binary: bin, CacheDir: "/c", Timeout: 10 * time.Second}
	if _, err := tr.Scan(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	env, _ := os.ReadFile(envFile)
	if strings.Contains(strings.ToLower(string(env)), "proxy") {
		t.Errorf("sbom scan environment carries a proxy:\n%s", env)
	}

	t.Setenv("SSL_CERT_FILE", "")
	t.Setenv("SSL_CERT_DIR", "")
	got := scanEnv("/d", []string{"TRIVY_USERNAME=u", "https_proxy=http://x", "HTTP_PROXY=http://x", "No_Proxy=*", "TRIVY_PASSWORD=p"})
	if strings.Join(got, " ") != "HOME=/d TMPDIR=/d TRIVY_USERNAME=u TRIVY_PASSWORD=p" {
		t.Errorf("scanEnv = %q", got)
	}
}

// A registry signed by an internal CA (step-ca) only verifies when trivy sees
// the trust store the container sets; 2026-11-17 every prod image scan failed
// with "certificate signed by unknown authority" because scanEnv dropped it.
func TestScanEnvKeepsTrustStore(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "/run/ca/bundle.pem")
	t.Setenv("SSL_CERT_DIR", "/run/ca")
	t.Setenv("HTTPS_PROXY", "http://x")
	got := strings.Join(scanEnv("/d", nil), " ")
	if got != "HOME=/d TMPDIR=/d SSL_CERT_FILE=/run/ca/bundle.pem SSL_CERT_DIR=/run/ca" {
		t.Errorf("scanEnv = %q", got)
	}
}
