// Package starttls runs the plaintext part of a STARTTLS-style negotiation, so that the crypto
// exposure scanner can probe services that speak TLS only after an upgrade step.
//
// Scope: Upgrade sends the minimum that the protocol needs to move the connection to TLS
// (SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL, XMPP, RDP) and then returns. The caller then wraps the
// connection in tls.Client and runs the handshake. The package never sends credentials and
// nothing beyond the negotiation. It reads only a bounded number of bytes (MaxResponse) from a
// peer, so a hostile server cannot use up memory. Every read and write follows the deadline and
// the cancellation of the context.
//
// Results: nil means that the peer agreed to TLS. An error that matches ErrNoTLS means that the
// server answered correctly but refuses or does not offer TLS (report as "plaintext only").
// Any other error means that the server did not answer as the protocol requires, or that the
// network failed or timed out.
package starttls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// MaxResponse is the largest number of bytes that Upgrade reads from the peer in total.
const MaxResponse = 64 << 10

// ErrUnsupported is returned for a protocol name that this package does not know.
var ErrUnsupported = errors.New("starttls: unsupported protocol")

// ErrNoTLS is returned when the server is reachable and speaks the protocol, but refuses TLS or
// does not offer it.
var ErrNoTLS = errors.New("starttls: server does not offer TLS")

// ehloName is the neutral client name that is sent in SMTP EHLO.
const ehloName = "patchsight.invalid"

type handler func(s *session) error

var handlers = map[string]handler{
	"smtp":     smtpUpgrade,
	"imap":     imapUpgrade,
	"pop3":     pop3Upgrade,
	"ftp":      ftpUpgrade,
	"ldap":     ldapUpgrade,
	"postgres": postgresUpgrade,
	"xmpp":     xmppUpgrade,
	"rdp":      rdpUpgrade,
}

// Upgrade runs the negotiation for proto on conn. An empty proto means implicit TLS: it returns
// nil at once and does not touch conn. On a nil return the caller must start the TLS handshake.
// An unknown proto gives an error that wraps ErrUnsupported.
//
// The deadline of ctx is applied to conn, and a cancelled ctx stops pending I/O. Before it returns,
// Upgrade removes the deadline from conn.
func Upgrade(ctx context.Context, conn net.Conn, proto string) error {
	if proto == "" {
		return nil
	}
	h, ok := handlers[proto]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnsupported, proto)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}()
	s := &session{ctx: ctx, conn: conn, budget: MaxResponse}
	err := h(s)
	if err != nil && ctx.Err() != nil && !errors.Is(err, ErrNoTLS) {
		err = fmt.Errorf("%w (%v)", ctx.Err(), err)
	}
	if err != nil {
		err = fmt.Errorf("starttls %s: %w", proto, err)
	}
	return err
}

// protoErr makes an error for a reply that the protocol does not allow. It quotes a short,
// printable part of the reply.
func protoErr(what string, got []byte) error {
	const maxQuote = 60
	if len(got) > maxQuote {
		got = got[:maxQuote]
	}
	q := make([]byte, 0, len(got))
	for _, b := range got {
		if b >= 0x20 && b < 0x7f {
			q = append(q, b)
		} else {
			q = append(q, '.')
		}
	}
	return fmt.Errorf("unexpected %s: %q", what, q)
}
