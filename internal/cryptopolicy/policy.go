// Package cryptopolicy decides how serious one observed cryptographic algorithm is. The
// rules are data (TOML), the defaults are in defaultRules, and the first matching rule wins.
// The package has no dependencies, so the config, the store and the scanner can all use it.
package cryptopolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Severities. Rank orders them worst first; UNKNOWN (not covered) is above INFO and NONE.
const (
	High    = "HIGH"
	Medium  = "MEDIUM"
	Low     = "LOW"
	Unknown = "UNKNOWN"
	Info    = "INFO"
	None    = "NONE" // an endpoint was read and no rule flagged anything
)

// Rank is the sort rank of a severity: HIGH 5, MEDIUM 4, LOW 3, UNKNOWN 2, INFO 1, anything else 0.
func Rank(sev string) int {
	switch sev {
	case High:
		return 5
	case Medium:
		return 4
	case Low:
		return 3
	case Unknown:
		return 2
	case Info:
		return 1
	}
	return 0
}

// SeverityOfRank is the inverse of Rank (0 = NONE).
func SeverityOfRank(r int) string {
	for _, s := range []string{High, Medium, Low, Unknown, Info} {
		if Rank(s) == r {
			return s
		}
	}
	return None
}

// Categories of an observation.
const (
	CatPubkey      = "pubkey"
	CatSignature   = "signature"
	CatKex         = "kex"
	CatCipher      = "cipher"
	CatMAC         = "mac"
	CatHash        = "hash"
	CatProtocol    = "protocol"
	CatCompression = "compression"
	CatPort        = "port" // a reachable TCP port (no rule by default)
)

// Tags used by the default rules.
const (
	TagQuantum  = "quantum-vulnerable"
	TagPQHybrid = "pq-hybrid"
)

// Rule is one policy rule. Category is required. Algorithm and Param are glob patterns
// (path.Match, case-insensitive; empty = any). MinBits and MaxBits bound the key or group size
// and only match an observation with a known size (bits > 0); 0 = no bound.
type Rule struct {
	ID        string   `toml:"id"`
	Category  string   `toml:"category"`
	Algorithm string   `toml:"algorithm"`
	Param     string   `toml:"param"`
	MinBits   int      `toml:"min_bits"`
	MaxBits   int      `toml:"max_bits"`
	Severity  string   `toml:"severity"`
	Reason    string   `toml:"reason"`
	Tags      []string `toml:"tags"`
}

// Verdict is the result of evaluating one observation. A zero Verdict (Rank 0) means no rule matched.
type Verdict struct {
	Severity string
	Rank     int
	Rule     string
	Reason   string
	// Tags is the comma-delimited tag list with a comma at both ends (",a,b,"), "" for none:
	// SQL can test it with LIKE '%,tag,%'.
	Tags string
}

// Validate checks one rule.
func (r Rule) Validate() error {
	switch r.Category {
	case CatPubkey, CatSignature, CatKex, CatCipher, CatMAC, CatHash, CatProtocol, CatCompression, CatPort:
	default:
		return fmt.Errorf("category %q is unknown (pubkey, signature, kex, cipher, mac, hash, protocol, compression)", r.Category)
	}
	if Rank(r.Severity) == 0 || r.Severity == Unknown {
		return fmt.Errorf("severity %q must be HIGH, MEDIUM, LOW or INFO", r.Severity)
	}
	if r.MinBits < 0 || r.MaxBits < 0 || (r.MaxBits > 0 && r.MinBits > r.MaxBits) {
		return errors.New("min_bits and max_bits must be 0 or positive, min_bits <= max_bits")
	}
	for _, p := range []string{r.Algorithm, r.Param} {
		if _, err := path.Match(strings.ToLower(p), ""); err != nil {
			return fmt.Errorf("pattern %q: %w", p, err)
		}
	}
	if strings.ContainsAny(r.ID+r.Reason, "\x00\r\n") {
		return errors.New("id and reason must be one line")
	}
	for _, t := range r.Tags {
		if t == "" || strings.ContainsAny(t, ", \x00\r\n") {
			return fmt.Errorf("tag %q must not be empty or contain a comma or space", t)
		}
	}
	return nil
}

// Policy is an ordered rule list.
type Policy struct {
	rules []Rule
	hash  string
}

// New builds a policy: the user rules first, then (unless replace) the default rules. Every
// rule is validated. A rule without an id gets one from its position.
func New(user []Rule, replace bool) (*Policy, error) {
	var rules []Rule
	for i, r := range user {
		if r.ID == "" {
			r.ID = fmt.Sprintf("user-%d", i+1)
		}
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		rules = append(rules, r)
	}
	if !replace {
		rules = append(rules, defaultRules...)
	}
	h := sha256.New()
	for _, r := range rules {
		// hash.Hash.Write is specified to never return an error.
		_, _ = fmt.Fprintf(h, "%s|%s|%s|%s|%d|%d|%s|%s|%s\n", r.ID, r.Category, strings.ToLower(r.Algorithm), strings.ToLower(r.Param),
			r.MinBits, r.MaxBits, r.Severity, r.Reason, strings.Join(r.Tags, ","))
	}
	return &Policy{rules: rules, hash: hex.EncodeToString(h.Sum(nil))}, nil
}

// Default is the policy with the shipped rules only.
func Default() *Policy {
	p, err := New(nil, false)
	if err != nil {
		panic(err) // the shipped rules are tested
	}
	return p
}

// Hash identifies the rule list; the store re-evaluates its observations when it changes.
func (p *Policy) Hash() string { return p.hash }

// Rules returns a copy of the effective rule list.
func (p *Policy) Rules() []Rule { return slices.Clone(p.rules) }

func glob(pat, s string) bool {
	if pat == "" || pat == "*" {
		return true
	}
	ok, err := path.Match(strings.ToLower(pat), strings.ToLower(s))
	return err == nil && ok
}

// Eval returns the verdict of the first matching rule, or a zero Verdict.
func (p *Policy) Eval(category, algorithm, param string, bits int) Verdict {
	for _, r := range p.rules {
		if r.Category != category || !glob(r.Algorithm, algorithm) || !glob(r.Param, param) {
			continue
		}
		if r.MinBits > 0 && (bits <= 0 || bits < r.MinBits) {
			continue
		}
		if r.MaxBits > 0 && (bits <= 0 || bits > r.MaxBits) {
			continue
		}
		v := Verdict{Severity: r.Severity, Rank: Rank(r.Severity), Rule: r.ID, Reason: r.Reason}
		if len(r.Tags) > 0 {
			v.Tags = "," + strings.Join(r.Tags, ",") + ","
		}
		return v
	}
	return Verdict{}
}

func qv(id, cat, alg, sev, reason string, maxB int) Rule {
	return Rule{ID: id, Category: cat, Algorithm: alg, MaxBits: maxB, Severity: sev, Reason: reason, Tags: []string{TagQuantum}}
}

func plain(id, cat, alg, sev, reason string) Rule {
	return Rule{ID: id, Category: cat, Algorithm: alg, Severity: sev, Reason: reason}
}

// defaultRules are the shipped rules. Order matters: the first match wins.
var defaultRules = []Rule{
	plain("proto-legacy-ssl", CatProtocol, "ssl*", High, "SSL is broken"),
	plain("proto-tls10", CatProtocol, "tls1.0", High, "TLS 1.0 is deprecated and weak"),
	plain("proto-tls11", CatProtocol, "tls1.1", High, "TLS 1.1 is deprecated and weak"),
	plain("proto-ssh1", CatProtocol, "ssh1", High, "SSH protocol 1 is broken"),
	plain("proto-plaintext", CatProtocol, "plaintext", High, "the service does not offer TLS: traffic is not encrypted"),
	plain("proto-openssl-seclevel0", CatProtocol, "openssl-seclevel-0", High, "OpenSSL security level 0 accepts broken algorithms (MD5, SHA-1, keys below 1024 bits)"),
	plain("proto-openssl-seclevel1", CatProtocol, "openssl-seclevel-1", Low, "OpenSSL security level 1 accepts 1024-bit keys and SHA-1 signatures"),

	plain("pubkey-dsa", CatPubkey, "dsa", High, "DSA keys are weak and obsolete"),
	qv("pubkey-rsa-lt2048", CatPubkey, "rsa", High, "RSA key below 2048 bits can be factored today", 2047),
	qv("pubkey-rsa", CatPubkey, "rsa", Medium, "RSA is broken by a quantum computer (Shor); key size 2048 or more, or unknown", 0),
	qv("pubkey-ecc", CatPubkey, "ec*", Medium, "elliptic curve keys are broken by a quantum computer (Shor)", 0),
	qv("pubkey-ed", CatPubkey, "ed*", Medium, "Edwards curve keys are broken by a quantum computer (Shor)", 0),
	plain("pubkey-unknown", CatPubkey, "unknown", Medium, "key type not recognised: not covered, treat as exposed"),

	plain("sig-md5", CatSignature, "*md5*", High, "MD5 signatures are broken"),
	plain("sig-md2", CatSignature, "*md2*", High, "MD2 signatures are broken"),
	plain("sig-sha1", CatSignature, "*sha1*", High, "SHA-1 signatures are broken"),
	plain("sig-ssh-rsa", CatSignature, "ssh-rsa", High, "ssh-rsa is RSA with SHA-1"),
	plain("sig-ssh-dss", CatSignature, "ssh-dss", High, "DSA signatures are weak and obsolete"),
	qv("sig-rsa", CatSignature, "*rsa*", Medium, "RSA signatures are broken by a quantum computer (Shor)", 0),
	qv("sig-ecdsa", CatSignature, "*ecdsa*", Medium, "ECDSA signatures are broken by a quantum computer (Shor)", 0),
	qv("sig-ed25519", CatSignature, "*ed25519*", Medium, "EdDSA signatures are broken by a quantum computer (Shor)", 0),
	qv("sig-ed448", CatSignature, "*ed448*", Medium, "EdDSA signatures are broken by a quantum computer (Shor)", 0),

	plain("kex-anon", CatKex, "*anon*", High, "anonymous key exchange has no authentication"),
	plain("kex-export", CatKex, "*export*", High, "export-grade key exchange is weak"),
	qv("kex-rsa-static", CatKex, "rsa-*", High, "RSA key exchange has no forward secrecy: recorded traffic can be decrypted once the key falls", 0),
	qv("kex-dh-lt2048", CatKex, "dh-*", High, "Diffie-Hellman group below 2048 bits is weak", 2047),
	qv("kex-dh", CatKex, "dh-*", Medium, "finite-field Diffie-Hellman is broken by a quantum computer (Shor)", 0),
	{ID: "kex-pq-hybrid", Category: CatKex, Algorithm: "*hybrid*", Severity: Info, Reason: "post-quantum hybrid key exchange", Tags: []string{TagPQHybrid}},
	qv("kex-ecdhe", CatKex, "ec*", Medium, "elliptic curve key exchange is broken by a quantum computer (Shor)", 0),

	plain("cipher-rc4", CatCipher, "rc4", High, "RC4 is broken"),
	plain("cipher-3des", CatCipher, "3des", High, "3DES is weak (Sweet32)"),
	plain("cipher-des", CatCipher, "des", High, "DES is broken"),
	plain("cipher-null", CatCipher, "null", High, "no encryption"),
	plain("cipher-export", CatCipher, "*export*", High, "export-grade cipher is weak"),
	plain("cipher-anon", CatCipher, "*anon*", High, "anonymous cipher suite has no authentication"),
	plain("cipher-blowfish", CatCipher, "blowfish*", High, "obsolete cipher"),
	plain("cipher-cast", CatCipher, "cast*", High, "obsolete cipher"),
	plain("cipher-rc2", CatCipher, "rc2*", High, "obsolete cipher"),
	plain("cipher-cbc", CatCipher, "*-cbc", Low, "CBC mode is fragile; prefer GCM or ChaCha20"),

	plain("mac-md5", CatMAC, "*md5*", High, "MD5 based MAC is weak"),
	plain("mac-sha1", CatMAC, "*sha1*", Low, "HMAC-SHA-1 is aging; prefer SHA-2"),
	plain("hash-md5", CatHash, "md5", High, "MD5 is broken"),
	plain("hash-sha1", CatHash, "sha1", Low, "SHA-1 is aging"),
}
