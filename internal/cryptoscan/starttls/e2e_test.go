package starttls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// testCert makes a self-signed certificate for example.test and a pool that trusts it.
func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example.test"},
		DNSNames:              []string{"example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// e2e starts a TCP server on 127.0.0.1 that runs negotiate and then a TLS handshake, then checks
// that Upgrade followed by a real handshake works and that data flows over TLS.
func e2e(t *testing.T, proto string, negotiate func(c net.Conn)) {
	t.Helper()
	cert, pool := testCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		negotiate(c)
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			done <- err
			return
		}
		_, err = tc.Write([]byte("hi"))
		done <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := Upgrade(ctx, conn, proto); err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	tc := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: "example.test", MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("read over TLS: %q %v", buf, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestEndToEndSMTP(t *testing.T) {
	e2e(t, "smtp", func(c net.Conn) {
		put(c, "220 mail.example.test ESMTP\r\n")
		line(c)
		put(c, "250-mail.example.test\r\n250 STARTTLS\r\n")
		if strings.TrimSpace(line(c)) == "STARTTLS" {
			put(c, "220 go ahead\r\n")
		}
	})
}

func TestEndToEndPostgres(t *testing.T) {
	e2e(t, "postgres", func(c net.Conn) {
		readFull(c, 8)
		put(c, "S")
	})
}

func TestEndToEndIMAPAndLDAP(t *testing.T) {
	t.Run("imap", func(t *testing.T) {
		e2e(t, "imap", func(c net.Conn) {
			imapServer("* CAPABILITY IMAP4rev1 STARTTLS\r\n", "a2 OK go\r\n")(c)
		})
	})
	t.Run("ldap", func(t *testing.T) {
		e2e(t, "ldap", ldapServer(ldapResp(0)))
	})
}
