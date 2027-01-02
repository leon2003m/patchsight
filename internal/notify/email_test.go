package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"mime/quotedprintable"

	"patchsight/internal/secret"
)

type testCA struct {
	pem  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), cert: c, key: key}
}

func (ca testCA) serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type fakeSMTP struct {
	port      int
	starttls  bool
	implicit  bool
	cert      tls.Certificate
	mu        sync.Mutex
	authLine  string
	mailFrom  string
	rcpts     []string
	data      string
	plainSeen bool // a MAIL command arrived before TLS
}

func startFakeSMTP(t *testing.T, f *fakeSMTP) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if f.implicit {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{f.cert}})
	}
	f.port = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	secure := f.implicit
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	say("220 localhost ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			say("250-localhost")
			if f.starttls && !secure {
				say("250-STARTTLS")
			}
			if secure {
				say("250-AUTH PLAIN")
			}
			say("250 8BITMIME")
		case up == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			c, secure = tc, true
			r = bufio.NewReader(tc)
			say = func(s string) { _, _ = tc.Write([]byte(s + "\r\n")) }
		case strings.HasPrefix(up, "AUTH PLAIN"):
			f.mu.Lock()
			f.authLine = line
			f.mu.Unlock()
			say("235 ok")
		case strings.HasPrefix(up, "MAIL FROM:"):
			f.mu.Lock()
			f.mailFrom = line
			if !secure {
				f.plainSeen = true
			}
			f.mu.Unlock()
			say("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			f.mu.Lock()
			f.rcpts = append(f.rcpts, line)
			f.mu.Unlock()
			say("250 ok")
		case up == "DATA":
			say("354 go")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			say("250 queued")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("500 what")
		}
	}
}

func testEmailCfg(f *fakeSMTP, ca testCA) EmailConfig {
	return EmailConfig{Host: "localhost", Port: f.port, Implicit: f.implicit, CAPEM: ca.pem,
		Username: "bot", Password: secret.New("s3cret"), From: "PatchSight <patchsight@example.org>",
		To: []string{"ops@example.org", "Sec Team <sec@example.org>"}, Timeout: 5 * time.Second}
}

func TestEmailSTARTTLSSend(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{starttls: true, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	e, err := NewEmail(testEmailCfg(f, ca))
	if err != nil {
		t.Fatal(err)
	}
	m := Message{Title: "Fix ready: café", Text: "line one\nline two", Link: "https://pw.example/proposals/1", Severity: SevHigh}
	if err := e.Notify(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.plainSeen {
		t.Error("MAIL before TLS")
	}
	want := "AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00bot\x00s3cret"))
	if f.authLine != want {
		t.Errorf("auth = %q", f.authLine)
	}
	if !strings.Contains(f.mailFrom, "<patchsight@example.org>") || len(f.rcpts) != 2 ||
		!strings.Contains(f.rcpts[1], "<sec@example.org>") {
		t.Errorf("envelope: %q %q", f.mailFrom, f.rcpts)
	}
	msg, err := mail.ReadMessage(strings.NewReader(f.data))
	if err != nil {
		t.Fatal(err)
	}
	h := msg.Header
	subj, err := new(mime.WordDecoder).DecodeHeader(h.Get("Subject"))
	if err != nil || subj != "[HIGH] Fix ready: café" {
		t.Errorf("subject %q %v", subj, err)
	}
	if h.Get("MIME-Version") != "1.0" || h.Get("Content-Type") != "text/plain; charset=utf-8" ||
		!strings.HasPrefix(h.Get("Message-ID"), "<") || !strings.HasSuffix(h.Get("Message-ID"), "@example.org>") {
		t.Errorf("headers: %v", h)
	}
	if _, err := h.Date(); err != nil {
		t.Errorf("date: %v", err)
	}
	if !strings.Contains(h.Get("From"), "patchsight@example.org") || !strings.Contains(h.Get("To"), "sec@example.org") {
		t.Errorf("from/to: %v", h)
	}
	body := new(strings.Builder)
	buf := make([]byte, 4096)
	qr := quotedprintable.NewReader(msg.Body)
	for {
		n, err := qr.Read(buf)
		body.Write(buf[:n])
		if err != nil {
			break
		}
	}
	for _, w := range []string{"[HIGH] Fix ready: café", "line one\r\nline two", "Open in PatchSight (login required): https://pw.example/proposals/1"} {
		if !strings.Contains(strings.ReplaceAll(body.String(), "\r\n", "\n"), strings.ReplaceAll(w, "\r\n", "\n")) {
			t.Errorf("body lacks %q: %q", w, body.String())
		}
	}
}

func TestEmailImplicitTLSSend(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{implicit: true, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	cfg := testEmailCfg(f, ca)
	cfg.Username, cfg.Password = "", secret.Secret{} // auth is optional
	e, err := NewEmail(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Notify(context.Background(), okMsg()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authLine != "" || f.data == "" {
		t.Errorf("auth=%q data=%q", f.authLine, f.data)
	}
}

func TestEmailRefusesWithoutSTARTTLS(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{starttls: false, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	e, _ := NewEmail(testEmailCfg(f, ca))
	err := e.Notify(context.Background(), okMsg())
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.authLine != "" || f.mailFrom != "" || f.data != "" {
		t.Error("something was sent in clear text")
	}
}

func TestEmailRefusesUntrustedCert(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	for _, implicit := range []bool{false, true} {
		f := &fakeSMTP{starttls: true, implicit: implicit, cert: ca.serverCert(t)}
		startFakeSMTP(t, f)
		cfg := testEmailCfg(f, ca)
		cfg.CAPEM = other.pem // server cert is not signed by this CA
		e, _ := NewEmail(cfg)
		if err := e.Notify(context.Background(), okMsg()); err == nil {
			t.Errorf("implicit=%v: untrusted certificate accepted", implicit)
		}
		f.mu.Lock()
		if f.authLine != "" || f.data != "" {
			t.Errorf("implicit=%v: data sent", implicit)
		}
		f.mu.Unlock()
		// no extra CA at all: system roots do not know the test CA
		cfg.CAPEM = nil
		e, _ = NewEmail(cfg)
		if err := e.Notify(context.Background(), okMsg()); err == nil {
			t.Errorf("implicit=%v: system roots accepted test CA", implicit)
		}
	}
}

func TestEmailWrongServerName(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{starttls: true, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	cfg := testEmailCfg(f, ca)
	cfg.Host = "127.0.0.1" // certificate only has the name localhost
	e, _ := NewEmail(cfg)
	if err := e.Notify(context.Background(), okMsg()); err == nil {
		t.Error("certificate for another name accepted")
	}
}

func TestEmailHeaderInjectionNeutralised(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{starttls: true, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	e, _ := NewEmail(testEmailCfg(f, ca))
	// Call Notify directly (no Fanout.prepare) to test the target on its own.
	m := Message{Title: "hello\r\nBcc: evil@example.net\r\nX-Evil: 1", Text: "body", Link: "https://pw.example/p/1", Severity: SevInfo}
	if err := e.Notify(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	msg, err := mail.ReadMessage(strings.NewReader(f.data))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Bcc") != "" || msg.Header.Get("X-Evil") != "" {
		t.Errorf("injected header: %v", msg.Header)
	}
	if len(f.rcpts) != 2 {
		t.Errorf("rcpts: %q", f.rcpts)
	}
	if strings.Contains(f.data[:strings.Index(f.data, "\r\n\r\n")], "evil@example.net") &&
		strings.Contains(f.data[:strings.Index(f.data, "\r\n\r\n")], "\r\nBcc:") {
		t.Error("Bcc line in header block")
	}
}

func TestEmailContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // never sends a greeting
		}
	}()
	e, _ := NewEmail(EmailConfig{Host: "localhost", Port: ln.Addr().(*net.TCPAddr).Port,
		From: "a@example.org", To: []string{"b@example.org"}, Timeout: 30 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := e.Notify(ctx, okMsg()); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("err=%v after %v", err, time.Since(start))
	}
}

func TestNewEmailValidation(t *testing.T) {
	good := EmailConfig{Host: "mail.example.org", From: "a@example.org", To: []string{"b@example.org"}}
	if _, err := NewEmail(good); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*EmailConfig){
		"no host":      func(c *EmailConfig) { c.Host = "" },
		"bad host":     func(c *EmailConfig) { c.Host = "a b" },
		"bad port":     func(c *EmailConfig) { c.Port = 70000 },
		"no from":      func(c *EmailConfig) { c.From = "" },
		"bad from":     func(c *EmailConfig) { c.From = "not an address" },
		"from newline": func(c *EmailConfig) { c.From = "a@example.org\r\nBcc: x@example.net" },
		"no to":        func(c *EmailConfig) { c.To = nil },
		"bad to":       func(c *EmailConfig) { c.To = []string{"nope"} },
		"to newline":   func(c *EmailConfig) { c.To = []string{"b@example.org\nBcc: x@example.net"} },
		"user no pass": func(c *EmailConfig) { c.Username = "u" },
		"pass no user": func(c *EmailConfig) { c.Password = secret.New("p") },
		"bad ca":       func(c *EmailConfig) { c.CAPEM = []byte("junk") },
	} {
		c := good
		mod(&c)
		if _, err := NewEmail(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if e, _ := NewEmail(EmailConfig{Host: "h", From: "a@example.org", To: []string{"b@example.org"}, Implicit: true}); !strings.HasSuffix(e.addr, ":"+strconv.Itoa(465)) {
		t.Errorf("default implicit port: %s", e.addr)
	}
}

// The email target gets the same prepared message as a chat target.
func TestEmailGetsSameMessageAsChat(t *testing.T) {
	ca := newTestCA(t)
	f := &fakeSMTP{starttls: true, cert: ca.serverCert(t)}
	startFakeSMTP(t, f)
	e, _ := NewEmail(testEmailCfg(f, ca))
	chat := &rec{name: "matrix"}
	fan := Fanout{Targets: []Notifier{chat, e}, Link: LinkPolicy{PublicURL: "https://pw.example"}}
	m := Message{Title: "See https://evil.example now", Text: "a.b.c", Link: "https://pw.example/proposals/1", Severity: SevCritical}
	if err := fan.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	msg, _ := mail.ReadMessage(strings.NewReader(f.data))
	subj, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if len(chat.got) != 1 || subj != "[CRITICAL] "+chat.got[0].Title || strings.Contains(subj, "://") {
		t.Errorf("chat=%+v subject=%q", chat.got, subj)
	}
}
