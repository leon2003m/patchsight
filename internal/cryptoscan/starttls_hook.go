package cryptoscan

import (
	"context"
	"net"

	"patchsight/internal/cryptoscan/starttls"
)

// upgrade runs the plain-text STARTTLS dialogue of proto on conn, so that the caller can start
// the TLS handshake. "" = TLS at once (nothing to do). A test can replace it.
// sni is the probed host name; XMPP servers need it as the stream domain.
var upgrade = func(ctx context.Context, c net.Conn, proto, sni string) error {
	if proto == "" {
		return nil
	}
	if proto == "xmpp" && sni != "" {
		ctx = starttls.WithXMPPDomain(ctx, sni)
	}
	return starttls.Upgrade(ctx, c, proto)
}
