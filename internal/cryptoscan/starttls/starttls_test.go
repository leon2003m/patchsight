package starttls

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fake runs server on one end of a pipe and returns the client end. The server end closes when
// server returns; the client end closes at the end of the test.
func fake(t *testing.T, server func(c net.Conn)) net.Conn {
	t.Helper()
	cl, sv := net.Pipe()
	go func() {
		defer sv.Close()
		server(sv)
	}()
	t.Cleanup(func() { cl.Close() })
	return cl
}

func put(c net.Conn, s string) { _, _ = c.Write([]byte(s)) }

// line reads one line (up to LF) from the fake client.
func line(c net.Conn) string {
	var b []byte
	one := make([]byte, 1)
	for {
		if _, err := c.Read(one); err != nil {
			return string(b)
		}
		b = append(b, one[0])
		if one[0] == '\n' {
			return strings.TrimRight(string(b), "\r\n")
		}
	}
}

func readFull(c net.Conn, n int) []byte {
	b := make([]byte, n)
	_, _ = io.ReadFull(c, b)
	return b
}

// flood writes data without a line end until the client hangs up.
func flood(c net.Conn) {
	chunk := bytes.Repeat([]byte("A"), 4096)
	for {
		if _, err := c.Write(chunk); err != nil {
			return
		}
	}
}

// hang reads and never answers, until the client hangs up.
func hang(c net.Conn) { _, _ = io.Copy(io.Discard, c) }

func smtpServer(ehlo string, starttls string) func(net.Conn) {
	return func(c net.Conn) {
		put(c, "220-mail.example.test ESMTP\r\n220 ready\r\n")
		if !strings.HasPrefix(line(c), "EHLO patchsight.invalid") {
			return
		}
		put(c, ehlo)
		if line(c) == "STARTTLS" {
			put(c, starttls)
		}
	}
}

func imapServer(caps, startRes string) func(net.Conn) {
	return func(c net.Conn) {
		put(c, "* OK IMAP ready\r\n")
		if line(c) != "a1 CAPABILITY" {
			return
		}
		put(c, caps+"a1 OK done\r\n")
		if line(c) == "a2 STARTTLS" {
			put(c, startRes)
		}
	}
}

func pop3Server(res string) func(net.Conn) {
	return func(c net.Conn) {
		put(c, "+OK POP3 ready\r\n")
		if line(c) == "STLS" {
			put(c, res)
		}
	}
}

func ftpServer(res string) func(net.Conn) {
	return func(c net.Conn) {
		put(c, "220-welcome\r\n220 ready\r\n")
		if line(c) == "AUTH TLS" {
			put(c, res)
		}
	}
}

func ldapServer(resp []byte) func(net.Conn) {
	return func(c net.Conn) {
		got := readFull(c, len(ldapStartTLSRequest()))
		if !bytes.Equal(got, ldapStartTLSRequest()) {
			return
		}
		_, _ = c.Write(resp)
	}
}

// ldapResp builds an ExtendedResponse with the given resultCode.
func ldapResp(code byte) []byte {
	res := berTLV(0x78, []byte{0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00})
	return berTLV(0x30, append([]byte{0x02, 0x01, 0x01}, res...))
}

func pgServer(answer byte) func(net.Conn) {
	return func(c net.Conn) {
		got := readFull(c, 8)
		if !bytes.Equal(got, []byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}) {
			return
		}
		_, _ = c.Write([]byte{answer})
	}
}

func xmppServer(features, res string) func(net.Conn) {
	return func(c net.Conn) {
		hdr := readUntilSuffix(c, "version='1.0'>")
		if !strings.Contains(hdr, "to='example.test'") {
			return
		}
		put(c, "<?xml version='1.0'?><stream:stream xmlns:stream='http://etherx.jabber.org/streams' from='example.test' version='1.0'>"+features)
		got := readUntilSuffix(c, "/>")
		if strings.Contains(got, "urn:ietf:params:xml:ns:xmpp-tls") {
			put(c, res)
		}
	}
}

func readUntilSuffix(c net.Conn, suffix string) string {
	var b []byte
	one := make([]byte, 1)
	for !bytes.HasSuffix(b, []byte(suffix)) {
		if _, err := c.Read(one); err != nil {
			break
		}
		b = append(b, one[0])
	}
	return string(b)
}

const xmppTLSFeatures = "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>"

func rdpServer(neg []byte) func(net.Conn) {
	return func(c net.Conn) {
		got := readFull(c, 19)
		if !bytes.Equal(got[:11], []byte{3, 0, 0, 0x13, 0x0e, 0xe0, 0, 0, 0, 0, 0}) || got[11] != 1 || got[15] != 3 {
			return
		}
		cc := append([]byte{0x06 + byte(len(neg)), 0xd0, 0, 0, 0, 0, 0}, neg...)
		resp := append([]byte{3, 0, 0, byte(4 + len(cc))}, cc...)
		_, _ = c.Write(resp)
	}
}

func rdpNeg(typ byte, val byte) []byte { return []byte{typ, 0, 8, 0, val, 0, 0, 0} }

var errAny = errors.New("any error")

func TestUpgrade(t *testing.T) {
	cases := []struct {
		name, proto string
		server      func(net.Conn)
		want        error // nil: success; ErrNoTLS; errAny: any error that is not ErrNoTLS
	}{
		{"smtp ok", "smtp", smtpServer("250-mail.example.test\r\n250-SIZE 100\r\n250 STARTTLS\r\n", "220 go ahead\r\n"), nil},
		{"smtp ok lowercase", "smtp", smtpServer("250-mail.example.test\r\n250 starttls\r\n", "220 go ahead\r\n"), nil},
		{"smtp not offered", "smtp", smtpServer("250-mail.example.test\r\n250 SIZE 100\r\n", "502 no\r\n"), ErrNoTLS},
		{"smtp single line ehlo", "smtp", smtpServer("250 mail.example.test\r\n", "502 no\r\n"), ErrNoTLS},
		{"smtp refused", "smtp", smtpServer("250-x\r\n250 STARTTLS\r\n", "454 TLS not available\r\n"), ErrNoTLS},
		{"smtp bad ehlo", "smtp", smtpServer("500 what\r\n", ""), errAny},
		{"smtp garbage", "smtp", func(c net.Conn) { put(c, "hello there\r\n") }, errAny},
		{"smtp code change", "smtp", func(c net.Conn) { put(c, "220-a\r\n221 b\r\n") }, errAny},
		{"smtp oversized", "smtp", flood, errAny},
		{"smtp slow", "smtp", hang, errAny},
		{"smtp closed", "smtp", func(net.Conn) {}, errAny},

		{"imap ok", "imap", imapServer("* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n", "a2 OK begin TLS\r\n"), nil},
		{"imap not offered", "imap", imapServer("* CAPABILITY IMAP4rev1\r\n", ""), ErrNoTLS},
		{"imap refused", "imap", imapServer("* CAPABILITY STARTTLS\r\n", "a2 NO no\r\n"), ErrNoTLS},
		{"imap bad", "imap", imapServer("* CAPABILITY STARTTLS\r\n", "a2 BAD no\r\n"), ErrNoTLS},
		{"imap garbage", "imap", func(c net.Conn) { put(c, "HTTP/1.1 400 Bad\r\n") }, errAny},
		{"imap oversized", "imap", flood, errAny},
		{"imap slow", "imap", hang, errAny},

		{"pop3 ok", "pop3", pop3Server("+OK begin TLS\r\n"), nil},
		{"pop3 refused", "pop3", pop3Server("-ERR no\r\n"), ErrNoTLS},
		{"pop3 garbage", "pop3", pop3Server("maybe\r\n"), errAny},
		{"pop3 bad greeting", "pop3", func(c net.Conn) { put(c, "-ERR busy\r\n") }, errAny},
		{"pop3 oversized", "pop3", flood, errAny},
		{"pop3 slow", "pop3", hang, errAny},

		{"ftp ok", "ftp", ftpServer("234 AUTH TLS ok\r\n"), nil},
		{"ftp refused", "ftp", ftpServer("502 not implemented\r\n"), ErrNoTLS},
		{"ftp refused 534", "ftp", ftpServer("534 no\r\n"), ErrNoTLS},
		{"ftp odd code", "ftp", ftpServer("150 odd\r\n"), errAny},
		{"ftp garbage", "ftp", func(c net.Conn) { put(c, "SSH-2.0-x\r\n") }, errAny},
		{"ftp oversized", "ftp", flood, errAny},
		{"ftp slow", "ftp", hang, errAny},

		{"ldap ok", "ldap", ldapServer(ldapResp(0)), nil},
		{"ldap unavailable", "ldap", ldapServer(ldapResp(52)), ErrNoTLS},
		{"ldap protocol error", "ldap", ldapServer(ldapResp(2)), ErrNoTLS},
		{"ldap garbage", "ldap", ldapServer([]byte("HTTP/1.1 400\r\n")), errAny},
		{"ldap huge length", "ldap", ldapServer([]byte{0x30, 0x82, 0xff, 0xff}), errAny},
		{"ldap indefinite length", "ldap", ldapServer([]byte{0x30, 0x80, 0, 0}), errAny},
		{"ldap short body", "ldap", ldapServer([]byte{0x30, 0x03, 0x02, 0x01, 0x01}), errAny},
		{"ldap slow", "ldap", hang, errAny},

		{"postgres ok", "postgres", pgServer('S'), nil},
		{"postgres refused", "postgres", pgServer('N'), ErrNoTLS},
		{"postgres old server", "postgres", pgServer('E'), ErrNoTLS},
		{"postgres garbage", "postgres", pgServer('X'), errAny},
		{"postgres slow", "postgres", hang, errAny},

		{"xmpp ok", "xmpp", xmppServer(xmppTLSFeatures, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"), nil},
		{"xmpp refused", "xmpp", xmppServer(xmppTLSFeatures, "<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"), ErrNoTLS},
		{"xmpp not offered", "xmpp", xmppServer("<stream:features><mechanisms/></stream:features>", ""), ErrNoTLS},
		{"xmpp stream error", "xmpp", xmppServer("<stream:error><host-unknown/></stream:error>", ""), errAny},
		{"xmpp garbage", "xmpp", func(c net.Conn) { put(c, "HTTP/1.1 400 Bad\r\n\r\n") }, errAny},
		{"xmpp oversized", "xmpp", flood, errAny},
		{"xmpp slow", "xmpp", hang, errAny},

		{"rdp ssl", "rdp", rdpServer(rdpNeg(0x02, 1)), nil},
		{"rdp hybrid", "rdp", rdpServer(rdpNeg(0x02, 2)), nil},
		{"rdp standard security", "rdp", rdpServer(rdpNeg(0x02, 0)), ErrNoTLS},
		{"rdp no negotiation data", "rdp", rdpServer(nil), ErrNoTLS},
		{"rdp ssl not allowed", "rdp", rdpServer(rdpNeg(0x03, 2)), ErrNoTLS},
		{"rdp no cert", "rdp", rdpServer(rdpNeg(0x03, 3)), ErrNoTLS},
		{"rdp other failure", "rdp", rdpServer(rdpNeg(0x03, 5)), errAny},
		{"rdp unknown type", "rdp", rdpServer(rdpNeg(0x09, 1)), errAny},
		{"rdp unknown selected", "rdp", rdpServer(rdpNeg(0x02, 4)), errAny},
		{"rdp garbage", "rdp", func(c net.Conn) { put(c, "HTTP/1.1 400 Bad\r\n") }, errAny},
		{"rdp slow", "rdp", hang, errAny},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := fake(t, tc.server)
			ctx, cancel := context.WithTimeout(WithXMPPDomain(context.Background(), "example.test"), 400*time.Millisecond)
			defer cancel()
			start := time.Now()
			err := Upgrade(ctx, conn, tc.proto)
			if d := time.Since(start); d > 3*time.Second {
				t.Fatalf("took %v, deadline was ignored", d)
			}
			switch tc.want {
			case nil:
				if err != nil {
					t.Fatalf("want success, got %v", err)
				}
			case errAny:
				if err == nil || errors.Is(err, ErrNoTLS) || errors.Is(err, ErrUnsupported) {
					t.Fatalf("want a plain error, got %v", err)
				}
			default:
				if !errors.Is(err, tc.want) {
					t.Fatalf("want %v, got %v", tc.want, err)
				}
			}
		})
	}
}

func TestUpgradeImplicitAndUnknown(t *testing.T) {
	cl, sv := net.Pipe()
	defer cl.Close()
	defer sv.Close()
	if err := Upgrade(context.Background(), cl, ""); err != nil {
		t.Fatalf("implicit TLS: %v", err)
	}
	err := Upgrade(context.Background(), cl, "gopher")
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("want ErrUnsupported, got %v", err)
	}
}

func TestUpgradeCancelled(t *testing.T) {
	conn := fake(t, hang)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	done := make(chan error, 1)
	go func() { done <- Upgrade(ctx, conn, "pop3") }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not stop Upgrade")
	}
}

func TestUpgradeBoundsMemory(t *testing.T) {
	var sent atomic.Int64 // written by the fake server goroutine
	conn := fake(t, func(c net.Conn) {
		chunk := bytes.Repeat([]byte("A"), 1024)
		for {
			n, err := c.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	if err := Upgrade(context.Background(), conn, "smtp"); err == nil {
		t.Fatal("want an error")
	}
	_ = conn.Close()
	if n := sent.Load(); n > MaxResponse+4096 {
		t.Fatalf("client took %d bytes, limit is %d", n, MaxResponse)
	}
}

func TestXMPPDomainRejectsMarkup(t *testing.T) {
	conn := fake(t, hang)
	ctx := WithXMPPDomain(context.Background(), "x' evil='")
	err := Upgrade(ctx, conn, "xmpp")
	if err == nil || errors.Is(err, ErrNoTLS) {
		t.Fatalf("want a plain error, got %v", err)
	}
}

// malformed holds replies that a hostile or broken server may send. Upgrade must return an error
// (or, for a few valid shapes, nil) and must not panic or hang.
var malformed = [][]byte{
	nil, {0}, {0xff}, {'\n'}, {'\r', '\n'}, []byte("\r\n\r\n\r\n"),
	[]byte("2"), []byte("22"), []byte("220"), []byte("220\r\n"), []byte("220-\r\n"), []byte("220-a\r\n"),
	[]byte("22x ok\r\n"), []byte("220_ok\r\n"), []byte("999 x\r\n"), []byte("-ERR\r\n"), []byte("+OK"),
	[]byte("* OK\r\n"), []byte("* BYE\r\n"), []byte("a1\r\n"), []byte("a1 OK\r\n"), []byte("* CAPABILITY\r\n"),
	{0x30}, {0x30, 0x00}, {0x30, 0x84, 1, 2, 3, 4}, {0x30, 0x02, 0x02, 0x01}, {0x30, 0x05, 0x02, 0x01, 0x01, 0x78, 0x00},
	{0x30, 0x07, 0x02, 0x01, 0x01, 0x78, 0x82, 0x0a, 0x01},
	{0x30, 0x08, 0x02, 0x01, 0x01, 0x78, 0x03, 0x0a, 0x01, 0x00},
	{3, 0, 0, 0}, {3, 0, 0, 4}, {3, 0, 0, 11, 0, 0xd0}, {3, 0, 0, 12, 6, 0xd0, 0, 0, 0, 0, 0, 2},
	{3, 0, 0xff, 0xff, 0, 0xd0}, {4, 0, 0, 19},
	[]byte("<stream:features>"), []byte("<stream:features/>"), []byte("</stream:stream>"), []byte("<proceed"),
	[]byte("<stream:features><starttls/></stream:features><proceed"),
	[]byte("<stream:features><starttls/></stream:features><failure/>"),
}

func runMalformed(t testing.TB, proto string, data []byte) error {
	cl, sv := net.Pipe()
	defer cl.Close()
	go func() {
		_, _ = io.Copy(io.Discard, sv)
	}()
	go func() {
		_, _ = sv.Write(data)
		sv.Close()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return Upgrade(ctx, cl, proto)
}

func TestMalformedReplies(t *testing.T) {
	for proto := range handlers {
		for i, data := range malformed {
			err := runMalformed(t, proto, data)
			if err == nil && !(proto == "xmpp" || proto == "pop3" || proto == "ldap") {
				t.Errorf("%s reply %d %q: want an error", proto, i, data)
			}
		}
	}
}

func FuzzUpgrade(f *testing.F) {
	protos := make([]string, 0, len(handlers))
	for p := range handlers {
		protos = append(protos, p)
	}
	sort.Strings(protos)
	for i := range protos {
		for _, d := range malformed {
			f.Add(byte(i), d)
		}
	}
	f.Fuzz(func(t *testing.T, which byte, data []byte) {
		_ = runMalformed(t, protos[int(which)%len(protos)], data)
	})
}
