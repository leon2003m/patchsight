package inventory

import (
	"errors"
	"fmt"
	"time"
)

// Limits of the patchsight.crypto.host item (the agent script keeps well below them).
const (
	MaxCryptoPorts     = 200
	MaxCryptoSuites    = 400
	MaxCryptoChain     = 8
	MaxCryptoCertFiles = 100
	MaxCryptoList      = 300
	maxCryptoString    = 512
	// CryptoFormat is the only format version the parser reads.
	CryptoFormat = 1
)

// ErrCryptoFormat: the item is JSON but not format 1 (an agent newer than PatchSight).
var ErrCryptoFormat = errors.New("inventory: crypto item has an unknown format version")

// CryptoScan is the parsed patchsight.crypto.host item: what one host reports about its own crypto
// interfaces (docs/ZABBIX-KEYS.md, "crypto"). All text is untrusted.
type CryptoScan struct {
	Format    int            `json:"format"`
	Generated string         `json:"generated"`
	OpenSSL   CryptoOpenSSL  `json:"openssl"`
	SSH       CryptoSSH      `json:"ssh"`
	TLS       CryptoTLS      `json:"tls"`
	CertFiles []CryptoCertAt `json:"certfiles"`
	Errors    []string       `json:"errors"`

	// GeneratedAt is Generated, parsed.
	GeneratedAt time.Time `json:"-"`
}

// CryptoOpenSSL is the system openssl: version and the settings of openssl.cnf.
type CryptoOpenSSL struct {
	Present      bool            `json:"present"`
	Version      string          `json:"version"`
	ConfigFound  bool            `json:"config_found"`
	SecLevel     *int            `json:"seclevel"` // nil or -1 = not set in CipherString
	Settings     []CryptoSetting `json:"settings"`
	CryptoPolicy string          `json:"crypto_policy"`
}

// CryptoSetting is one openssl.cnf setting (MinProtocol, CipherString, ...).
type CryptoSetting struct {
	K string `json:"k"`
	V string `json:"v"`
}

// CryptoSSH is the effective sshd configuration (sshd -T).
type CryptoSSH struct {
	Present                  bool            `json:"present"`
	Ports                    []int           `json:"ports"`
	Kex                      []string        `json:"kex"`
	Ciphers                  []string        `json:"ciphers"`
	MACs                     []string        `json:"macs"`
	HostKeyAlgorithms        []string        `json:"hostkeyalgorithms"`
	PubkeyAcceptedAlgorithms []string        `json:"pubkeyacceptedalgorithms"`
	HostKeys                 []CryptoHostKey `json:"hostkeys"`
}

// CryptoHostKey is one SSH host key: type (rsa, ecdsa, ed25519, dsa), size and SHA-256 fingerprint (hex).
type CryptoHostKey struct {
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Fingerprint string `json:"fp"`
}

// CryptoTLS is the local TLS test of the listening ports.
type CryptoTLS struct {
	PortsTotal       int             `json:"ports_total"`
	PortsTested      int             `json:"ports_tested"`
	Handshakes       int             `json:"handshakes"`
	UntestedVersions []string        `json:"untested_versions"`
	PlainPorts       []int           `json:"plain_ports"`
	Endpoints        []CryptoTLSPort `json:"endpoints"`
}

// CryptoTLSPort is one listening port that was tested. Status is "ok" or "error".
type CryptoTLSPort struct {
	Port     int           `json:"port"`
	Addr     string        `json:"addr"`
	StartTLS string        `json:"starttls"`
	Status   string        `json:"status"`
	Reason   string        `json:"reason"`
	Versions []string      `json:"versions"`
	Suites   []CryptoSuite `json:"suites"`
	Groups   []string      `json:"groups"`
	Chain    []CryptoCert  `json:"chain"`
	Notes    []string      `json:"notes"`
}

// CryptoSuite is one accepted cipher suite: protocol version, name (IANA where known) and the
// temporary key the server used ("DH, 2048 bits", "X25519, 253 bits"; "" for none).
type CryptoSuite struct {
	Version string `json:"v"`
	Name    string `json:"s"`
	Temp    string `json:"t"`
}

// CryptoCert is one certificate: key algorithm (rsa, ecdsa, ed25519, ...), size, curve, signature
// algorithm (OpenSSL name), SHA-256 fingerprint (hex) and a few descriptive fields.
type CryptoCert struct {
	Alg         string   `json:"alg"`
	Bits        int      `json:"bits"`
	Curve       string   `json:"curve"`
	SigAlg      string   `json:"sigalg"`
	Fingerprint string   `json:"fp"`
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	SANs        []string `json:"sans"`
	NotAfter    string   `json:"not_after"`
}

// CryptoCertAt is a certificate file on disk.
type CryptoCertAt struct {
	Path string     `json:"path"`
	Cert CryptoCert `json:"cert"`
}

// ParseCrypto parses the patchsight.crypto.host item: the header "#pw-v1 crypto" and one JSON document.
// A value of another format version, with a bad timestamp, or beyond the limits is rejected as a
// whole: the host is then not covered, never clean.
func ParseCrypto(s string) (CryptoScan, error) {
	return ParseAgent[CryptoScan](s, "crypto", CryptoFormat, ErrCryptoFormat)
}

func (c *CryptoScan) setGenerated(t time.Time) { c.GeneratedAt = t }

func (c *CryptoScan) check() error {
	if len(c.TLS.Endpoints) > MaxCryptoPorts || len(c.CertFiles) > MaxCryptoCertFiles || len(c.Errors) > MaxCryptoList {
		return ErrTooManyRows
	}
	for _, p := range c.TLS.Endpoints {
		if len(p.Suites) > MaxCryptoSuites*4 || len(p.Chain) > MaxCryptoChain || len(p.Groups) > MaxCryptoList || len(p.Versions) > 8 {
			return ErrTooManyRows
		}
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("%w: crypto port", ErrBadHeader)
		}
	}
	for _, l := range [][]string{c.SSH.Kex, c.SSH.Ciphers, c.SSH.MACs, c.SSH.HostKeyAlgorithms, c.SSH.PubkeyAcceptedAlgorithms} {
		if len(l) > MaxCryptoList {
			return ErrTooManyRows
		}
	}
	if len(c.SSH.HostKeys) > 32 || len(c.SSH.Ports) > 32 || len(c.OpenSSL.Settings) > 64 {
		return ErrTooManyRows
	}
	for _, p := range c.SSH.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("%w: ssh port", ErrBadHeader)
		}
	}
	return nil
}

// clip cuts every free text to a safe length.
func (c *CryptoScan) clip() {
	cut := func(s *string) {
		if len(*s) > maxCryptoString {
			*s = (*s)[:maxCryptoString]
		}
	}
	cutAll := func(l []string) {
		for i := range l {
			cut(&l[i])
		}
	}
	cut(&c.OpenSSL.Version)
	cut(&c.OpenSSL.CryptoPolicy)
	for i := range c.OpenSSL.Settings {
		cut(&c.OpenSSL.Settings[i].K)
		cut(&c.OpenSSL.Settings[i].V)
	}
	for _, l := range [][]string{c.SSH.Kex, c.SSH.Ciphers, c.SSH.MACs, c.SSH.HostKeyAlgorithms, c.SSH.PubkeyAcceptedAlgorithms, c.Errors, c.TLS.UntestedVersions} {
		cutAll(l)
	}
	for i := range c.SSH.HostKeys {
		cut(&c.SSH.HostKeys[i].Type)
		cut(&c.SSH.HostKeys[i].Fingerprint)
	}
	clipCert := func(k *CryptoCert) {
		for _, s := range []*string{&k.Alg, &k.Curve, &k.SigAlg, &k.Fingerprint, &k.Subject, &k.Issuer, &k.NotAfter} {
			cut(s)
		}
		cutAll(k.SANs)
	}
	for i := range c.TLS.Endpoints {
		p := &c.TLS.Endpoints[i]
		cut(&p.Addr)
		cut(&p.StartTLS)
		cut(&p.Status)
		cut(&p.Reason)
		cutAll(p.Versions)
		cutAll(p.Groups)
		cutAll(p.Notes)
		for j := range p.Suites {
			cut(&p.Suites[j].Version)
			cut(&p.Suites[j].Name)
			cut(&p.Suites[j].Temp)
		}
		for j := range p.Chain {
			clipCert(&p.Chain[j])
		}
	}
	for i := range c.CertFiles {
		cut(&c.CertFiles[i].Path)
		clipCert(&c.CertFiles[i].Cert)
	}
}
