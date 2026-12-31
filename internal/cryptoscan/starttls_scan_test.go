package cryptoscan

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// serveSMTP runs a minimal SMTP server. With cfg != nil it offers STARTTLS and switches to TLS.
func serveSMTP(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				fmt.Fprint(c, "220 mail.example.test ESMTP\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(cmd, "EHLO"):
						if cfg != nil {
							fmt.Fprint(c, "250-mail.example.test\r\n250 STARTTLS\r\n")
						} else {
							fmt.Fprint(c, "250-mail.example.test\r\n250 SIZE 1000\r\n")
						}
					case cmd == "STARTTLS" && cfg != nil:
						fmt.Fprint(c, "220 go ahead\r\n")
						tc := tls.Server(c, cfg)
						_ = tc.Handshake()
						return
					case cmd == "QUIT":
						fmt.Fprint(c, "221 bye\r\n")
						return
					default:
						fmt.Fprint(c, "502 not implemented\r\n")
					}
				}
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func TestScanSTARTTLS(t *testing.T) {
	withTLS := serveSMTP(t, &tls.Config{Certificates: []tls.Certificate{rsaCert(t, 2048)}, MinVersion: tls.VersionTLS12})
	plain := serveSMTP(t, nil)
	targets := []string{
		fmt.Sprintf("smtp-tls=127.0.0.1:%d/smtp", withTLS),
		fmt.Sprintf("smtp-plain=127.0.0.1:%d/smtp", plain),
	}
	sc, st := newScanner(t, targets, nil)
	if err := sc.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h := hostVerdict(t, st, store.CryptoOwnerTarget, "smtp-tls"); h.Verdict != "MEDIUM" {
		t.Errorf("smtp-tls: verdict %s, want MEDIUM (status %s)", h.Verdict, h.Status)
	}
	hasObs(t, st, "smtp-tls", "pubkey", "rsa")
	if h := hostVerdict(t, st, store.CryptoOwnerTarget, "smtp-plain"); h.Verdict != "HIGH" {
		t.Errorf("smtp-plain: verdict %s, want HIGH (status %s)", h.Verdict, h.Status)
	}
	if o := hasObs(t, st, "smtp-plain", "protocol", "plaintext"); o.Severity != "HIGH" {
		t.Errorf("plaintext obs %+v", o)
	}
}
