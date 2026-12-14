package cryptoscan

import (
	"context"
	//lint:ignore SA1019 we only inspect DSA keys of peers to flag them; nothing is signed with DSA
	"crypto/dsa" // #nosec G505 -- only to name the key type of a certificate we inspect
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"patchsight/internal/cryptopolicy"
	"patchsight/internal/cryptoscan/starttls"
	"patchsight/internal/store"
)

// dialFunc opens a TCP connection (net.Dialer.DialContext in production).
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Outcome of one probe unit.
type outcome int

const (
	outRefused outcome = iota // nothing listens
	outTimeout                // no answer (filtered, host down)
	outOpen                   // the port answered: Endpoint is set
)

// classifyDial maps a dial error to refused or timeout/unreachable.
func classifyDial(err error) outcome {
	if errors.Is(err, syscall.ECONNREFUSED) {
		return outRefused
	}
	return outTimeout
}

// tlsProber probes one TLS endpoint (implicit TLS or after STARTTLS).
type tlsProber struct {
	addr, sni string
	starttls  string // "" = TLS at once
	timeout   time.Duration
	deep      bool
	dial      dialFunc
}

type hsResult struct {
	state    tls.ConnectionState
	certs    [][]byte
	dialErr  error
	preErr   error // the STARTTLS upgrade failed
	err      error // the TLS handshake failed
	complete bool
}

func (r hsResult) ok() bool { return r.complete }

// handshake opens a new connection, upgrades it when needed and tries one TLS handshake.
func (p *tlsProber) handshake(ctx context.Context, cfg *tls.Config) hsResult {
	var r hsResult
	c, err := p.dial(ctx, "tcp", p.addr)
	if err != nil {
		r.dialErr = err
		return r
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(p.timeout))
	if err := upgrade(ctx, c, p.starttls, p.sni); err != nil {
		r.preErr = err
		return r
	}
	_ = c.SetDeadline(time.Now().Add(p.timeout)) // Upgrade clears the deadline; the handshake gets its own
	cfg = cfg.Clone()
	cfg.InsecureSkipVerify = true // #nosec G402 -- inspection only: nothing is trusted, no data is sent
	cfg.ServerName = p.sni
	cfg.SessionTicketsDisabled = true // every probe is a full handshake; nothing is resumed
	cfg.ClientSessionCache = nil
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error { // #nosec G123 -- no resumption; only records the chain
		r.certs = raw
		return nil
	}
	tc := tls.Client(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		r.err = err
		return r
	}
	r.state = tc.ConnectionState()
	r.complete = true
	return r
}

func allSuites() []*tls.CipherSuite {
	return append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
}

// suitesFor returns the IDs of the suites usable at TLS version v (never TLS 1.3: Go does not let a client choose those).
func suitesFor(v uint16) []uint16 {
	var ids []uint16
	for _, s := range allSuites() {
		if slices.Contains(s.SupportedVersions, v) && v != tls.VersionTLS13 {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

func suiteName(id uint16) string { return tls.CipherSuiteName(id) }

// probe runs the whole TLS probe. It returns the outcome and, when the port answered, the endpoint result.
func (p *tlsProber) probe(ctx context.Context, protocol string) (outcome, store.CryptoEndpointIn) {
	ep := store.CryptoEndpointIn{Protocol: protocol, SNI: ""}
	var set obsSet
	var notes []string

	// Base handshake: what a modern client gets.
	base := p.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13}) // #nosec G402 -- inspection: we must offer legacy versions to detect them
	if base.dialErr != nil {
		return classifyDial(base.dialErr), ep
	}
	if errors.Is(base.preErr, starttls.ErrNoTLS) {
		// The service answers in plain text and does not offer TLS: everything it carries is unencrypted.
		set.add(obs(cryptopolicy.CatProtocol, "plaintext", "", 0, "", ""))
		ep.Status = store.CryptoStatusOK
		ep.Obs = set.list
		ep.Notes = "the service does not offer STARTTLS"
		return outOpen, ep
	}
	var certs [][]byte
	certs = base.certs
	negotiated := base
	if !base.ok() {
		// A legacy-only server: offer every suite Go knows, up to TLS 1.2.
		legacy := p.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CipherSuites: allIDs()}) // #nosec G402 -- inspection: we must offer legacy versions to detect them
		if legacy.dialErr != nil {
			return classifyDial(legacy.dialErr), ep
		}
		if len(legacy.certs) > 0 {
			certs = legacy.certs
		}
		negotiated = legacy
		if !legacy.ok() && len(certs) == 0 {
			ep.Status = store.CryptoStatusError
			ep.Error = shortErr(firstErr(base, legacy))
			return outOpen, ep
		}
	}
	if negotiated.ok() {
		set.add(obs(cryptopolicy.CatProtocol, tlsVersionName(negotiated.state.Version), "", 0, "", ""))
		set.addAll(tlsSuiteObs(tls.CipherSuiteName(negotiated.state.CipherSuite)))
		if negotiated.state.CurveID != 0 {
			set.add(groupObs(negotiated.state.CurveID))
		}
	} else {
		notes = append(notes, "no handshake completed; only the certificate chain was read")
	}
	if len(certs) > 0 {
		set.addAll(certObs(certs))
	}
	if p.deep {
		notes = append(notes, p.deepProbe(ctx, &set)...)
	} else {
		notes = append(notes, "deep=false: only the negotiated values were recorded")
	}
	ep.Status = store.CryptoStatusOK
	ep.Obs = set.list
	ep.Notes = strings.Join(notes, "; ")
	return outOpen, ep
}

func allIDs() []uint16 {
	var ids []uint16
	for _, s := range allSuites() {
		if !slices.Equal(s.SupportedVersions, []uint16{tls.VersionTLS13}) {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

func firstErr(rs ...hsResult) error {
	for _, r := range rs {
		switch {
		case r.preErr != nil:
			return r.preErr
		case r.err != nil:
			return r.err
		}
	}
	return errors.New("handshake failed")
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// deepProbe enumerates versions, suites and groups. It returns notes about what Go cannot test.
func (p *tlsProber) deepProbe(ctx context.Context, set *obsSet) []string {
	accepted := map[uint16]bool{}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
		if ctx.Err() != nil {
			return nil
		}
		cfg := &tls.Config{MinVersion: v, MaxVersion: v}
		if v != tls.VersionTLS13 {
			cfg.CipherSuites = suitesFor(v)
		}
		r := p.handshake(ctx, cfg)
		if !r.ok() {
			continue
		}
		accepted[v] = true
		set.add(obs(cryptopolicy.CatProtocol, tlsVersionName(v), "", 0, "", ""))
		if v == tls.VersionTLS13 {
			set.addAll(tlsSuiteObs(tls.CipherSuiteName(r.state.CipherSuite)))
		}
		// Suites: offer all, remove the one the server picked, repeat until it refuses.
		if v != tls.VersionTLS13 {
			left := suitesFor(v)
			for pick := r.state.CipherSuite; ; {
				set.addAll(tlsSuiteObs(suiteName(pick)))
				left = slices.DeleteFunc(left, func(id uint16) bool { return id == pick })
				if len(left) == 0 || ctx.Err() != nil {
					break
				}
				n := p.handshake(ctx, &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: left})
				if !n.ok() {
					break
				}
				pick = n.state.CipherSuite
			}
		}
	}
	groups := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	for _, g := range groups {
		if ctx.Err() != nil {
			return nil
		}
		pqOnly := g == tls.X25519MLKEM768 || g == tls.SecP256r1MLKEM768 || g == tls.SecP384r1MLKEM1024
		for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
			if !accepted[v] || (v == tls.VersionTLS12 && pqOnly) {
				continue
			}
			if r := p.handshake(ctx, &tls.Config{MinVersion: v, MaxVersion: v, CurvePreferences: []tls.CurveID{g}}); r.ok() && r.state.CurveID == g { // #nosec G402 -- inspection: we must offer legacy versions to detect them
				set.add(groupObs(g))
				break
			}
		}
	}
	notes := []string{
		"finite-field DH (DHE suites, ffdhe groups) cannot be tested: Go has no DHE support",
	}
	if accepted[tls.VersionTLS13] {
		notes = append(notes, "TLS 1.3 suites cannot be chosen by a Go client: only the negotiated one is recorded")
	}
	return notes
}

type certDetails struct {
	Role      string   `json:"role"`
	SubjectCN string   `json:"subject_cn,omitempty"`
	IssuerCN  string   `json:"issuer_cn,omitempty"`
	SANs      []string `json:"sans,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	SigAlg    string   `json:"sig_alg,omitempty"`
	Curve     string   `json:"curve,omitempty"`
}

// certObs turns the certificate chain the server sent into pubkey and signature observations.
// An RSA intermediate counts as exposure too. A self-signed root in the chain is a trust anchor:
// its public key counts, its own signature does not.
func certObs(raw [][]byte) []store.CryptoObsIn {
	var out []store.CryptoObsIn
	for i, der := range raw {
		role := "chain"
		if i == 0 {
			role = "leaf"
		}
		sum := sha256.Sum256(der)
		fp := hex.EncodeToString(sum[:])
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			// Never clean: an unreadable certificate is flagged as a key of unknown type and size.
			out = append(out, obs(cryptopolicy.CatPubkey, "rsa", "", 0, fp, jsonOf(certDetails{Role: role, SigAlg: "unparseable: " + shortErr(err)})))
			continue
		}
		d := certDetails{Role: role, SubjectCN: cert.Subject.CommonName, IssuerCN: cert.Issuer.CommonName, NotAfter: cert.NotAfter.UTC().Format(time.RFC3339), SigAlg: cert.SignatureAlgorithm.String()}
		for j, s := range append(slices.Clone(cert.DNSNames), ipStrings(cert.IPAddresses)...) {
			if j >= maxSANs {
				break
			}
			d.SANs = append(d.SANs, s)
		}
		alg, param, bits := pubkeyOf(cert.PublicKey)
		if alg == "ecdsa" {
			d.Curve = param
		}
		out = append(out, obs(cryptopolicy.CatPubkey, alg, param, bits, fp, jsonOf(d)))
		selfSigned := cert.Subject.String() == cert.Issuer.String() && cert.IsCA
		if i == 0 || !selfSigned {
			if sa := cert.SignatureAlgorithm.String(); sa != "" && cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
				out = append(out, obs(cryptopolicy.CatSignature, sa, "", 0, fp, jsonOf(d)))
			} else {
				out = append(out, obs(cryptopolicy.CatSignature, "unknown-signature", "", 0, fp, jsonOf(d)))
			}
		}
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// pubkeyOf returns the normalized algorithm, param (bits or curve) and bits of a public key.
func pubkeyOf(k any) (alg, param string, bits int) {
	switch pk := k.(type) {
	case *rsa.PublicKey:
		b := pk.N.BitLen()
		return "rsa", fmt.Sprint(b), b
	case *ecdsa.PublicKey:
		return "ecdsa", pk.Curve.Params().Name, pk.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "ed25519", "", 256
	case *dsa.PublicKey:
		b := pk.P.BitLen()
		return "dsa", fmt.Sprint(b), b
	}
	return "unknown", "", 0
}
