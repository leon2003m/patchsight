package vuln

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/secret"
)

// testCA makes a CA and a server certificate for 127.0.0.1 signed by it.
func testCA(t *testing.T) (caPEM []byte, serverCert tls.Certificate) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test registry ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "registry"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestScanImageExtraCAGoesToTrivyOnlyForItsRegistry(t *testing.T) {
	sysBundle := filepath.Join(t.TempDir(), "system.pem")
	if err := os.WriteFile(sysBundle, []byte("SYSTEM-BUNDLE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", sysBundle)
	auth := ImageAuth{Credentials: []RegistryCredential{
		{Registry: "a.example", Username: "u", Password: secret.New("p"), CAPEM: []byte("EXTRA-CA\n")},
		{Registry: "b.example", Username: "u", Password: secret.New("p")},
	}}
	fix, _ := filepath.Abs("testdata/trivy-ubuntu2404.json")
	run := func(reg string) (certFile, bundle string) {
		envFile := filepath.Join(t.TempDir(), "env")
		copyFile := filepath.Join(t.TempDir(), "bundle")
		// The fake trivy copies the file that SSL_CERT_FILE names.
		bin := fakeTrivy(t, "env > "+envFile+"\ncp \"$SSL_CERT_FILE\" "+copyFile+"\ncat "+fix)
		tr := &Trivy{Binary: bin, CacheDir: "/cache/x", Timeout: 10 * time.Second}
		if _, err := tr.ScanImage(context.Background(), reg+"/p/app@"+testDigest, auth); err != nil {
			t.Fatal(err)
		}
		env, _ := os.ReadFile(envFile)
		b, _ := os.ReadFile(copyFile)
		return lineValue(string(env), "SSL_CERT_FILE="), string(b)
	}
	f, b := run("a.example")
	if f == sysBundle || !strings.Contains(b, "SYSTEM-BUNDLE") || !strings.Contains(b, "EXTRA-CA") {
		t.Errorf("a.example: file %q bundle %q", f, b)
	}
	if _, err := os.Stat(f); err == nil {
		t.Error("temp bundle was not removed after the scan")
	}
	f, b = run("b.example")
	if f != sysBundle || strings.Contains(b, "EXTRA-CA") {
		t.Errorf("b.example must keep the system store: file %q bundle %q", f, b)
	}
	if got := os.Getenv("SSL_CERT_FILE"); got != sysBundle {
		t.Errorf("global trust store changed: %q", got)
	}
}

func TestHarborExtraCAThroughTLSConfig(t *testing.T) {
	caPEM, cert := testCA(t)
	hs := &hbServer{status: "Success", report: hbReport(hbNow, hbDigest, hbVuln("CVE-2024-1", "libssl3", "3.0.1-1", "3.0.2-1", "Critical"))}
	plain, _ := hs.start(t)
	// Serve the same handler over TLS with the private CA.
	srv := httptest.NewUnstartedServer(plain.Config.Handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	reg := strings.TrimPrefix(srv.URL, "https://")
	ref := reg + "/dockerhub/clusterzx/paperless-ai@" + hbDigest
	mk := func(ca []byte) *Harbor {
		return &Harbor{Auth: ImageAuth{Credentials: []RegistryCredential{{Registry: reg, Username: "u", Password: secret.New("p"), CAPEM: ca}}},
			Now: func() time.Time { return hbClock }}
	}
	if _, err := mk(nil).HarborReport(context.Background(), ref); err == nil {
		t.Fatal("private CA trusted without ca_file")
	}
	if _, err := mk(caPEM).HarborReport(context.Background(), ref); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
}
