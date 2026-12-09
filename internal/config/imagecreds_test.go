package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func credCfg(t *testing.T, images string) (*Config, error) {
	t.Helper()
	return Load(write(t, "kill_switch_path = \"/k\"\n[trivy]\nenabled = true\n[images]\n"+images))
}

func TestImageCredentialsMulti(t *testing.T) {
	dir := t.TempDir()
	pw1, pw2, ca := filepath.Join(dir, "pw1"), filepath.Join(dir, "pw2"), filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(pw1, []byte("one-secret\n"), 0o600)
	_ = os.WriteFile(pw2, []byte("two-secret\n"), 0o600)
	_ = os.WriteFile(ca, []byte(testCAPEM(t)), 0o600)
	c, err := credCfg(t, `registries = ["a.example:443", "b.example"]
[[images.credentials]]
registry = "a.example:443"
username = "ua"
password_file = "`+pw1+`"
[[images.credentials]]
registry = "b.example"
username = "ub"
password_file = "`+pw2+`"
ca_file = "`+ca+`"
`)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.ImageAuth()
	if err != nil || len(a.Credentials) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	if a.Credentials[1].Registry != "b.example" || a.Credentials[1].Password.Reveal() != "two-secret" ||
		len(a.Credentials[1].CAPEM) == 0 || len(a.Credentials[0].CAPEM) != 0 {
		t.Errorf("%+v", a.Credentials)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", a, a), "secret") {
		t.Error("password leaks through formatting")
	}
}

func TestImageCredentialsShorthandAndConflict(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(pw, []byte("x-secret\n"), 0o600)
	// The shorthand plus an entry for ANOTHER registry is fine.
	c, err := credCfg(t, `registries = ["a.example", "b.example"]
username = "old"
password_file = "`+pw+`"
[[images.credentials]]
registry = "b.example"
username = "ub"
password_file = "`+pw+`"
`)
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.ImageAuth()
	if err != nil || len(a.Credentials) != 2 || a.Credentials[0].Registry != "a.example" || a.Credentials[0].Username != "old" {
		t.Fatalf("%+v %v", a, err)
	}
	// Both forms for the same registry (default = the first) is an error.
	_, err = credCfg(t, `registries = ["a.example", "b.example"]
username = "old"
password_file = "`+pw+`"
[[images.credentials]]
registry = "A.example"
username = "ub"
password_file = "`+pw+`"
`)
	if err == nil || !strings.Contains(err.Error(), "only one form") {
		t.Errorf("conflict: %v", err)
	}
}

func TestImageCredentialsValidation(t *testing.T) {
	pw := filepath.Join(t.TempDir(), "pw")
	_ = os.WriteFile(pw, []byte("x-secret\n"), 0o600)
	entry := func(reg, user, file string) string {
		return "[[images.credentials]]\nregistry = \"" + reg + "\"\nusername = \"" + user + "\"\npassword_file = \"" + file + "\"\n"
	}
	head := `registries = ["a.example"]` + "\n"
	cases := map[string]struct{ cfg, want string }{
		"not in allowlist": {head + entry("evil.example", "u", pw), "not in images.registries"},
		"duplicate":        {head + entry("a.example", "u", pw) + entry("A.EXAMPLE", "v", pw), "more than one credential"},
		"empty user":       {head + entry("a.example", "", pw), "username is empty"},
		"control char":     {head + entry("a.example", `u\nx`, pw), "control characters"},
		"empty registry":   {head + entry("", "u", pw), "registry is empty"},
		"no password file": {head + entry("a.example", "u", ""), "password_file is empty"},
	}
	for name, tc := range cases {
		if _, err := credCfg(t, tc.cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// An unreadable password file and a bad CA fail in ImageAuth, without a secret in the error.
	c, err := credCfg(t, head+entry("a.example", "u", "/nonexistent/pw"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ImageAuth(); err == nil || !strings.Contains(err.Error(), "a.example") {
		t.Errorf("missing password file: %v", err)
	}
	bad := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(bad, []byte("not a pem"), 0o600)
	c, err = credCfg(t, head+entry("a.example", "u", pw)+"ca_file = \""+bad+"\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ImageAuth(); err == nil || !strings.Contains(err.Error(), "ca_file") || strings.Contains(err.Error(), "x-secret") {
		t.Errorf("bad CA: %v", err)
	}
}

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
