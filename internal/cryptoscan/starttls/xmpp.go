package starttls

import (
	"context"
	"errors"
	"strings"
)

type xmppDomainKey struct{}

// WithXMPPDomain returns a context that carries the XMPP domain (the "to" attribute of the stream
// header). XMPP servers often serve several domains and reject an unknown one. Without it, Upgrade
// uses "localhost". Only letters, digits and ".-_:[]" are accepted; Upgrade refuses any other
// value, so the value cannot inject markup into the stream header.
func WithXMPPDomain(ctx context.Context, domain string) context.Context {
	return context.WithValue(ctx, xmppDomainKey{}, domain)
}

func xmppDomain(ctx context.Context) (string, error) {
	d, _ := ctx.Value(xmppDomainKey{}).(string)
	if d == "" {
		return "localhost", nil
	}
	for _, c := range d {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(".-_:[]", c)
		if !ok {
			return "", errors.New("invalid XMPP domain")
		}
	}
	return d, nil
}

func xmppUpgrade(s *session) error {
	domain, err := xmppDomain(s.ctx)
	if err != nil {
		return err
	}
	hdr := "<?xml version='1.0'?><stream:stream to='" + domain +
		"' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
	if err = s.write([]byte(hdr)); err != nil {
		return err
	}
	// The features list ends the server's opening; a stream error or a close ends it early.
	data, err := s.readUntil("</stream:features>", "<stream:features/>", "</stream:error>", "</stream:stream>")
	if err != nil {
		return err
	}
	text := string(data)
	if !strings.Contains(text, "<stream:features") {
		return protoErr("XMPP stream opening", data)
	}
	if !strings.Contains(text, "<starttls") {
		return ErrNoTLS
	}
	if err = s.write([]byte("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")); err != nil {
		return err
	}
	data, err = s.readUntil("<proceed", "<failure")
	if err != nil {
		return err
	}
	if !strings.HasSuffix(string(data), "<proceed") {
		return ErrNoTLS
	}
	_, err = s.readUntil(">") // the rest of the proceed element
	return err
}
