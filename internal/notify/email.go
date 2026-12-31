package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"patchsight/internal/secret"
)

// EmailConfig is the SMTP target. The connection is always encrypted and the
// server certificate is always verified: there is no option to skip that.
type EmailConfig struct {
	Host     string // SMTP server name, checked against the certificate
	Port     int    // 0 = 587 (STARTTLS) or 465 (Implicit)
	Implicit bool   // implicit TLS (port 465); false = STARTTLS
	CAPEM    []byte // optional extra CA certificates (PEM); system roots are always used
	Username string // optional; SMTP AUTH PLAIN, only over TLS
	Password secret.Secret
	From     string
	To       []string
	Timeout  time.Duration // dial and whole session
}

// Email sends a plain text mail with net/smtp.
type Email struct {
	addr     string
	tlsCfg   *tls.Config
	implicit bool
	user     string
	pass     secret.Secret
	from     *mail.Address
	to       []*mail.Address
	timeout  time.Duration
}

// NewEmail validates c.
func NewEmail(c EmailConfig) (*Email, error) {
	if c.Host == "" || strings.ContainsAny(c.Host, " \t\r\n/@[]") {
		return nil, errors.New("email: host is missing or invalid")
	}
	port := c.Port
	if port == 0 {
		port = 587
		if c.Implicit {
			port = 465
		}
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("email: port must be between 1 and 65535")
	}
	from, err := parseAddr(c.From)
	if err != nil {
		return nil, fmt.Errorf("email: from: %w", err)
	}
	if len(c.To) == 0 {
		return nil, errors.New("email: to needs at least one address")
	}
	var to []*mail.Address
	for _, s := range c.To {
		a, err := parseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("email: to: %w", err)
		}
		to = append(to, a)
	}
	if strings.ContainsAny(c.Username, "\r\n\x00") {
		return nil, errors.New("email: username contains control characters")
	}
	if c.Username != "" && !c.Password.IsSet() {
		return nil, errors.New("email: username needs a password")
	}
	if c.Username == "" && c.Password.IsSet() {
		return nil, errors.New("email: password needs a username")
	}
	tc := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}
	if len(c.CAPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(c.CAPEM) {
			return nil, errors.New("email: ca_file has no valid PEM certificate")
		}
		tc.RootCAs = pool
	}
	t := c.Timeout
	if t <= 0 {
		t = 10 * time.Second
	}
	return &Email{addr: net.JoinHostPort(c.Host, strconv.Itoa(port)), tlsCfg: tc, implicit: c.Implicit,
		user: c.Username, pass: c.Password, from: from, to: to, timeout: t}, nil
}

func parseAddr(s string) (*mail.Address, error) {
	if s == "" {
		return nil, errors.New("address is missing")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return nil, errors.New("address contains control characters")
	}
	a, err := mail.ParseAddress(s)
	if err != nil {
		return nil, errors.New("not a valid address")
	}
	return a, nil
}

// Name implements Notifier.
func (e *Email) Name() string { return "email" }

// stripCRLF replaces every control character in a header value by a space.
func stripCRLF(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
}

// emailMessage builds the mail. Subject and body carry the same content as the
// chat targets.
func (e *Email) emailMessage(m Message, now time.Time) ([]byte, error) {
	subject := "[" + strings.ToUpper(string(m.Severity)) + "] " + m.Title
	body := subject
	if m.Text != "" {
		body += "\n\n" + m.Text
	}
	body += "\n\nOpen in PatchSight (login required): " + m.Link + "\n"
	return e.rawMessage(subject, body, now)
}

// rawMessage builds the mail from a finished subject and plain text body.
func (e *Email) rawMessage(subject, body string, now time.Time) ([]byte, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, errors.New("no random message id")
	}
	domain := e.from.Address[strings.LastIndex(e.from.Address, "@")+1:]
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + stripCRLF(v) + "\r\n") }
	h("From", e.from.String())
	var rcpt []string
	for _, a := range e.to {
		rcpt = append(rcpt, a.String())
	}
	h("To", strings.Join(rcpt, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", stripCRLF(subject)))
	h("Date", now.Format(time.RFC1123Z))
	h("Message-ID", "<"+hex.EncodeToString(id[:])+"@"+domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	if _, err := w.Write([]byte(body)); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Notify implements Notifier.
func (e *Email) Notify(ctx context.Context, m Message) error {
	msg, err := e.emailMessage(m, time.Now())
	if err != nil {
		return err
	}
	return e.deliver(ctx, msg)
}

// SendText sends a finished plain text mail (the weekly digest). It uses the same
// verified TLS session as Notify. The caller owns the text: subject and body are
// not wrapped, and the body is not capped.
func (e *Email) SendText(ctx context.Context, subject, body string) error {
	msg, err := e.rawMessage(subject, body, time.Now())
	if err != nil {
		return err
	}
	return e.deliver(ctx, msg)
}

func (e *Email) deliver(ctx context.Context, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.addr)
	if err != nil {
		return errors.New("email: cannot connect to the SMTP server")
	}
	defer func() {
		if err := conn.Close(); err != nil {
			slog.Warn("email: close SMTP connection", "err", err)
		}
	}()
	// The deadline covers the whole session; cancelling ctx closes the connection.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := e.session(ctx, conn, msg); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("email: %w", ctx.Err())
		}
		return err
	}
	return nil
}

func (e *Email) session(ctx context.Context, conn net.Conn, msg []byte) error {
	if e.implicit {
		tc := tls.Client(conn, e.tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return errors.New("email: TLS handshake failed (certificate not trusted or wrong name?)")
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, e.tlsCfg.ServerName)
	if err != nil {
		return errors.New("email: SMTP greeting failed")
	}
	defer func() {
		// SMTP delivery has completed or failed; QUIT is best-effort cleanup.
		_ = c.Close()
	}()
	if err := c.Hello("patchsight"); err != nil {
		return errors.New("email: EHLO failed")
	}
	if !e.implicit {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("email: server does not offer STARTTLS; refusing to send unencrypted")
		}
		if err := c.StartTLS(e.tlsCfg); err != nil {
			return errors.New("email: STARTTLS failed (certificate not trusted or wrong name?)")
		}
	}
	if e.user != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("email: server does not offer AUTH")
		}
		if err := c.Auth(smtp.PlainAuth("", e.user, e.pass.Reveal(), e.tlsCfg.ServerName)); err != nil {
			return errors.New("email: SMTP authentication failed")
		}
	}
	if err := c.Mail(e.from.Address); err != nil {
		return errors.New("email: sender rejected")
	}
	for _, a := range e.to {
		if err := c.Rcpt(a.Address); err != nil {
			return errors.New("email: recipient rejected")
		}
	}
	w, err := c.Data()
	if err != nil {
		return errors.New("email: DATA rejected")
	}
	if _, err := w.Write(msg); err != nil {
		return errors.New("email: write failed")
	}
	if err := w.Close(); err != nil {
		return errors.New("email: message rejected")
	}
	_ = c.Quit()
	return nil
}
