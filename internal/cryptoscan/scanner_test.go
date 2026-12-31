package cryptoscan

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

func selfSigned(t *testing.T, key crypto.Signer, pub crypto.PublicKey, sig x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber:       big.NewInt(1),
		Subject:            pkix.Name{CommonName: "host-a.example.test"},
		DNSNames:           []string{"host-a.example.test"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(time.Hour),
		SignatureAlgorithm: sig,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func rsaCert(t *testing.T, bits int) tls.Certificate {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return selfSigned(t, k, &k.PublicKey, x509.SHA256WithRSA)
}

func ecdsaCert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return selfSigned(t, k, &k.PublicKey, x509.ECDSAWithSHA256)
}

func ed25519Cert(t *testing.T) tls.Certificate {
	pub, k, _ := ed25519.GenerateKey(rand.Reader)
	return selfSigned(t, k, pub, x509.PureEd25519)
}

// serveTLS starts a local TLS server and returns its port.
func serveTLS(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func serveSSH(t *testing.T, keys ...ssh.Signer) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	cfg := &ssh.ServerConfig{NoClientAuth: false, PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, fmt.Errorf("no") }}
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if sc, _, _, err := ssh.NewServerConn(c, cfg); err == nil {
					_ = sc.Close()
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}

func newScanner(t *testing.T, targets []string, mut func(*config.Crypto)) (*Scanner, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tr := true
	cfg := config.Crypto{Enabled: true, Targets: targets, Deep: &tr, Concurrency: 4,
		Timeout: config.Duration{Duration: 3 * time.Second}, Interval: config.Duration{Duration: time.Hour}}
	cfg.TLSPorts, cfg.SSHPorts, cfg.STARTTLSPorts = []int{1}, []int{1}, []string{"2=smtp"}
	if mut != nil {
		mut(&cfg)
	}
	return New(Options{Cfg: cfg, Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Hosts: func(context.Context) ([]HostAddr, error) { return nil, nil }}), st
}

func hostVerdict(t *testing.T, st *store.Store, kind, owner string) store.CryptoHost {
	t.Helper()
	h, _, ok, err := st.CryptoHostDetail(context.Background(), store.AllScope, kind, owner)
	if err != nil || !ok {
		t.Fatalf("owner %s: ok=%v err=%v", owner, ok, err)
	}
	return h
}

func hasObs(t *testing.T, st *store.Store, owner, cat, alg string) store.CryptoObservation {
	t.Helper()
	_, eps, _, _ := st.CryptoHostDetail(context.Background(), store.AllScope, store.CryptoOwnerTarget, owner)
	for _, e := range eps {
		obs, _ := st.CryptoEndpointObservations(context.Background(), store.AllScope, e.ID, false)
		for _, o := range obs {
			if o.Category == cat && o.Algorithm == alg {
				return o
			}
		}
	}
	t.Fatalf("%s: no %s/%s observation", owner, cat, alg)
	return store.CryptoObservation{}
}

func TestScanTLSVerdicts(t *testing.T) {
	tls12 := func(c tls.Certificate, suites ...uint16) *tls.Config {
		return &tls.Config{Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12, CipherSuites: suites}
	}
	rsa1024 := serveTLS(t, tls12(rsaCert(t, 1024)))
	rsa2048 := serveTLS(t, tls12(rsaCert(t, 2048)))
	rsa3072 := serveTLS(t, tls12(rsaCert(t, 3072)))
	staticKex := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{rsaCert(t, 2048)}, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}})
	ec := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{ecdsaCert(t)}})
	ed := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{ed25519Cert(t)}})
	legacy := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{rsaCert(t, 2048)}, MinVersion: tls.VersionTLS10})
	closed := closedPort(t)

	var targets []string
	ports := map[string]int{"rsa1024": rsa1024, "rsa2048": rsa2048, "rsa3072": rsa3072, "static": staticKex, "ecdsa": ec, "ed25519": ed, "closed": closed, "legacy": legacy}
	for n, p := range ports {
		targets = append(targets, fmt.Sprintf("%s=127.0.0.1:%d/tls", n, p))
	}
	sc, st := newScanner(t, targets, nil)
	if err := sc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"rsa1024": "HIGH", "static": "HIGH", "rsa2048": "MEDIUM", "rsa3072": "MEDIUM", "ecdsa": "MEDIUM", "ed25519": "MEDIUM", "closed": "UNKNOWN", "legacy": "HIGH"}
	for n, v := range want {
		if h := hostVerdict(t, st, store.CryptoOwnerTarget, n); h.Verdict != v {
			t.Errorf("%s: verdict %s, want %s (status %s)", n, h.Verdict, v, h.Status)
		}
	}
	if h := hostVerdict(t, st, store.CryptoOwnerTarget, "closed"); h.Status != store.CryptoHostNoPort {
		t.Errorf("closed status %q", h.Status)
	}
	if o := hasObs(t, st, "rsa1024", "pubkey", "rsa"); o.Bits != 1024 || o.Severity != "HIGH" {
		t.Errorf("rsa1024 obs %+v", o)
	}
	hasObs(t, st, "rsa2048", "pubkey", "rsa")
	hasObs(t, st, "ecdsa", "pubkey", "ecdsa")
	hasObs(t, st, "ed25519", "pubkey", "ed25519")
	if o := hasObs(t, st, "static", "kex", "rsa-static"); o.Severity != "HIGH" {
		t.Errorf("static kex %+v", o)
	}
	hasObs(t, st, "rsa2048", "kex", "ecdhe-x25519")
	hasObs(t, st, "legacy", "protocol", "tls1.0")
	hasObs(t, st, "legacy", "cipher", "aes128-cbc")
	if o := hasObs(t, st, "ecdsa", "kex", "x25519-mlkem768-hybrid"); o.Severity != "INFO" {
		t.Errorf("pq kex %+v", o)
	}
	hasObs(t, st, "ecdsa", "port", "tcp/"+fmt.Sprint(ec))
}

func TestScanSSH(t *testing.T) {
	var signers []ssh.Signer
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	s1, _ := ssh.NewSignerFromKey(rk)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s2, _ := ssh.NewSignerFromKey(ek)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	s3, _ := ssh.NewSignerFromKey(edk)
	signers = append(signers, s1, s2, s3)
	port := serveSSH(t, signers...)
	sc, st := newScanner(t, []string{fmt.Sprintf("sshbox=127.0.0.1:%d/ssh", port)}, nil)
	if err := sc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := hostVerdict(t, st, store.CryptoOwnerTarget, "sshbox")
	if h.Verdict != "MEDIUM" && h.Verdict != "HIGH" {
		t.Fatalf("ssh verdict %s", h.Verdict)
	}
	if o := hasObs(t, st, "sshbox", "pubkey", "rsa"); o.Bits != 2048 {
		t.Errorf("ssh rsa host key %+v", o)
	}
	hasObs(t, st, "sshbox", "pubkey", "ecdsa")
	hasObs(t, st, "sshbox", "pubkey", "ed25519")
	hasObs(t, st, "sshbox", "protocol", "ssh2")
	hasObs(t, st, "sshbox", "kex", "ecdhe-x25519")
	hasObs(t, st, "sshbox", "cipher", "chacha20")
}

func TestScanPublicAndExclude(t *testing.T) {
	sc, st := newScanner(t, []string{"pub=203.0.113.9:443/tls", "skip=127.0.0.1:1/tls"}, func(c *config.Crypto) {
		c.Exclude = []string{"127.0.0.1"}
	})
	if err := sc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := hostVerdict(t, st, store.CryptoOwnerTarget, "pub")
	if h.Verdict != "UNKNOWN" || h.Status != store.CryptoHostPublic || !strings.Contains(h.Note, "public, not opted in") {
		t.Errorf("public: %+v", h)
	}
	if h := hostVerdict(t, st, store.CryptoOwnerTarget, "skip"); h.Verdict != "UNKNOWN" || h.Status != CryptoHostExcluded {
		t.Errorf("excluded: %+v", h)
	}
}

func TestScanHostsAndShutdown(t *testing.T) {
	port := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{rsaCert(t, 2048)}})
	sc, st := newScanner(t, nil, func(c *config.Crypto) { c.TLSPorts = []int{port}; c.SSHPorts = []int{closedPort(t)} })
	sc.o.Hosts = func(context.Context) ([]HostAddr, error) {
		return []HostAddr{{Name: "host-a", IPs: []string{"127.0.0.1"}}, {Name: "host-noip"}}, nil
	}
	if err := sc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := hostVerdict(t, st, store.CryptoOwnerHost, "host-a"); h.Verdict != "MEDIUM" || h.RSAEndpoints == 0 {
		t.Errorf("host-a %+v", h)
	}
	// a host name asks again with SNI: two endpoints on the port
	_, eps, _, _ := st.CryptoHostDetail(context.Background(), store.AllScope, store.CryptoOwnerHost, "host-a")
	if len(eps) != 2 {
		t.Errorf("want plain and SNI endpoint, got %d", len(eps))
	}
	if h := hostVerdict(t, st, store.CryptoOwnerHost, "host-noip"); h.Verdict != "UNKNOWN" || h.Status != store.CryptoHostNoAddr {
		t.Errorf("no address: %+v", h)
	}
	// a cancelled context returns at once
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	_ = sc.RunOnce(ctx)
	if time.Since(start) > 3*time.Second {
		t.Error("cancelled run did not return")
	}
}
