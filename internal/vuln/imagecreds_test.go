package vuln

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/secret"
)

func multiAuth() ImageAuth {
	return ImageAuth{Credentials: []RegistryCredential{
		{Registry: "a.example:443", Username: "user-a", Password: secret.New("pass-a")},
		{Registry: "b.example", Username: "user-b", Password: secret.New("pass-b")},
	}}
}

func TestCredentialsForSeveralRegistries(t *testing.T) {
	a := multiAuth()
	for reg, want := range map[string]string{"a.example:443": "user-a", "A.Example:443": "user-a", "b.example": "user-b"} {
		if u, _, ok := a.credentialsFor(reg); !ok || u != want {
			t.Errorf("%s: %q %v", reg, u, ok)
		}
	}
	// Other registries, other ports and look-alike hosts get nothing.
	for _, reg := range []string{"c.example", "a.example", "a.example:444", "b.example:443", "evil-b.example", "b.example.evil.example", ""} {
		if _, _, ok := a.credentialsFor(reg); ok {
			t.Errorf("credential offered to %q", reg)
		}
	}
	// An entry without a password or user never matches.
	bad := ImageAuth{Credentials: []RegistryCredential{{Registry: "x.example", Username: "u"}, {Registry: "y.example", Password: secret.New("p")}}}
	for _, reg := range []string{"x.example", "y.example"} {
		if _, _, ok := bad.credentialsFor(reg); ok {
			t.Errorf("incomplete entry used for %q", reg)
		}
	}
}

func TestScanImageEachRegistryGetsOnlyItsCredential(t *testing.T) {
	fix, _ := filepath.Abs("testdata/trivy-ubuntu2404.json")
	auth := multiAuth()
	for ref, want := range map[string]string{
		"a.example:443/proj/app@" + testDigest: "user-a:pass-a",
		"b.example/proj/app@" + testDigest:     "user-b:pass-b",
		"c.example/proj/app@" + testDigest:     "", // not configured: anonymous
		// Pull-through proxy: the scan goes to the proxy registry, so its account applies.
		"b.example/ghcr-proxy/org/app@" + testDigest: "user-b:pass-b",
	} {
		envFile := filepath.Join(t.TempDir(), "env")
		tr := &Trivy{Binary: fakeTrivy(t, "env > "+envFile+"\ncat "+fix), CacheDir: "/cache/x", Timeout: 10 * time.Second}
		if _, err := tr.ScanImage(context.Background(), ref, auth); err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		env, _ := os.ReadFile(envFile)
		got := ""
		if strings.Contains(string(env), "TRIVY_USERNAME=") {
			got = lineValue(string(env), "TRIVY_USERNAME=") + ":" + lineValue(string(env), "TRIVY_PASSWORD=")
		}
		if got != want {
			t.Errorf("%s: got %q want %q", ref, got, want)
		}
		if want == "" && (strings.Contains(string(env), "pass-a") || strings.Contains(string(env), "pass-b")) {
			t.Errorf("%s: a password reached an anonymous scan", ref)
		}
	}
}

func lineValue(env, prefix string) string {
	for _, l := range strings.Split(env, "\n") {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			return v
		}
	}
	return ""
}

func TestHarborSeveralRegistriesRightBasicAuth(t *testing.T) {
	mk := func() (*hbServer, string, string) {
		hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "libssl3", "3.0.1-1", "3.0.2-1", "Critical"))}
		_, ref := hs.start(t)
		return hs, ref, hbCredReg
	}
	hs1, ref1, reg1 := mk()
	hs2, ref2, reg2 := mk()
	hs3, ref3, _ := mk()
	h := &Harbor{Auth: ImageAuth{AllowHTTP: true, Credentials: []RegistryCredential{
		{Registry: reg1, Username: "one", Password: secret.New("pw-one")},
		{Registry: reg2, Username: "two", Password: secret.New("pw-two")},
	}}, Now: func() time.Time { return hbClock }}
	for _, tc := range []struct {
		hs   *hbServer
		ref  string
		want string
	}{{hs1, ref1, "one:pw-one"}, {hs2, ref2, "two:pw-two"}, {hs3, ref3, ":"}} {
		if _, err := h.HarborReport(context.Background(), tc.ref); err != nil {
			t.Fatal(err)
		}
		if len(tc.hs.auths) == 0 {
			t.Fatal("no request")
		}
		for _, a := range tc.hs.auths {
			if a != tc.want {
				t.Errorf("server got Basic %q, want %q", a, tc.want)
			}
		}
	}
}
