// Package cryptolibs knows which package names are cryptographic libraries. It
// holds the default list (OS packages, language packages, Java, Go, Rust and
// .NET libraries), merges the operator's changes from the [cryptography_libs] config
// section, and tells the store which names to read and how to label them. It
// reads nothing and sends nothing: the inventory is already in the database.
package cryptolibs

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Ecosystem keys. The inventory of a host has "os" (dpkg), "pypi", "npm",
// "composer", "cargo", "golang" and "java" (the host ecosystem "maven"); "nuget" is matched
// in container image reports only, because the trivy report does not name the
// ecosystem of a package.
const (
	EcoOS       = "os"
	EcoPyPI     = "pypi"
	EcoNPM      = "npm"
	EcoComposer = "composer"
	EcoGo       = "golang"
	EcoJava     = "java"
	EcoCargo    = "cargo"
	EcoNuGet    = "nuget"
)

// Ecosystems is the order in which an image package is tried against the
// ecosystems; the first match gives its kind.
var Ecosystems = []string{EcoOS, EcoPyPI, EcoNPM, EcoComposer, EcoGo, EcoJava, EcoCargo, EcoNuGet}

// Limits of the configuration.
const (
	MaxFamilies    = 200
	maxPatternLen  = 128
	maxNameLen     = 64
	minPrefixRunes = 2
)

// Family is one library family and the package-name patterns of each ecosystem.
// A pattern is an exact name or a prefix that ends in one "*". Matching ignores case.
type Family struct {
	Name     string
	Patterns map[string][]string // ecosystem key -> patterns
}

var rePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:/@-]*\*?$`)

// ValidPattern reports whether p is an exact package name or a prefix that ends in "*".
func ValidPattern(p string) error {
	if len(p) > maxPatternLen {
		return fmt.Errorf("pattern %q is longer than %d bytes", p, maxPatternLen)
	}
	if !rePattern.MatchString(p) {
		return fmt.Errorf("pattern %q is not valid: use a package name, or a prefix with one * at the end", p)
	}
	if strings.HasSuffix(p, "*") && len(p)-1 < minPrefixRunes {
		return fmt.Errorf("pattern %q is too short: a prefix needs at least %d characters before the *", p, minPrefixRunes)
	}
	return nil
}

// rule is one compiled pattern.
type rule struct {
	family, eco string
	prefix      bool
	orig, text  string // as written, without the *; lower case
}

// Set is the compiled list of crypto libraries. The zero value matches nothing.
type Set struct {
	families []string
	rules    []rule
	exact    map[string]string // eco+"\x00"+lower name -> family
}

// Defaults returns the built-in families.
func Defaults() []Family {
	type e = map[string][]string
	s := func(v ...string) []string { return v }
	f := func(name string, p e) Family { return Family{Name: name, Patterns: p} }
	return []Family{
		f("OpenSSL", e{EcoOS: s("openssl", "libssl*", "openssl-libs", "libcrypto*"), EcoCargo: s("openssl", "openssl-sys", "openssl-src")}),
		f("GnuTLS", e{EcoOS: s("gnutls", "libgnutls*", "gnutls-utils")}),
		f("libgcrypt", e{EcoOS: s("libgcrypt*")}),
		f("NSS", e{EcoOS: s("libnss3*", "nss", "nss-util", "nss-softokn*")}),
		f("LibreSSL", e{EcoOS: s("libressl", "libressl-*", "libtls*")}),
		f("BoringSSL", e{EcoOS: s("boringssl", "libboringssl*"), EcoCargo: s("boring", "boring-sys")}),
		f("wolfSSL", e{EcoOS: s("wolfssl", "libwolfssl*")}),
		f("mbed TLS", e{EcoOS: s("mbedtls", "libmbedtls*", "libmbedcrypto*", "libmbedx509*", "mbedtls-*")}),
		f("libsodium", e{EcoOS: s("libsodium*"), EcoPyPI: s("PyNaCl"), EcoNPM: s("sodium-native", "libsodium-wrappers")}),
		f("Nettle", e{EcoOS: s("nettle", "libnettle*", "libhogweed*")}),
		f("Botan", e{EcoOS: s("botan", "libbotan*", "botan-*")}),
		f("Crypto++", e{EcoOS: s("libcrypto++*", "cryptopp", "crypto++")}),
		f("OpenSSH", e{EcoOS: s("openssh", "openssh-server", "openssh-client", "openssh-sftp-server", "openssh-clients", "openssh-keygen")}),
		f("liboqs", e{EcoOS: s("liboqs*", "oqs-provider"), EcoPyPI: s("liboqs-python")}),
		f("Python cryptography", e{EcoPyPI: s("cryptography", "pycryptodome", "pycryptodomex", "pyOpenSSL", "pycrypto", "M2Crypto")}),
		f("Bouncy Castle", e{EcoComposer: s("bouncycastle/*"), EcoJava: s("bcprov*", "bcpkix*", "bcutil*", "bctls*", "org.bouncycastle:*"), EcoNuGet: s("BouncyCastle*", "Portable.BouncyCastle")}),
		f("Go crypto", e{EcoGo: s("golang.org/x/crypto", "golang.org/x/crypto/*", "github.com/cloudflare/circl")}),
		f("Java crypto", e{EcoJava: s("org.conscrypt:*", "com.google.crypto.tink:*")}),
		f("Node crypto", e{EcoNPM: s("node-forge", "jsrsasign", "crypto-js", "elliptic", "tweetnacl")}),
		f("Rust crypto", e{EcoCargo: s("ring", "rustls", "rustls-*", "aws-lc-rs", "aws-lc-sys", "native-tls")}),
		f("PHP crypto", e{EcoComposer: s("phpseclib/*", "paragonie/*", "defuse/php-encryption", "firebase/php-jwt")}),
	}
}

// Build merges the operator's changes into the defaults: disable names default
// families to drop, extra adds families or, with the name of a default family,
// replaces it. Names compare without regard to case. An unknown name in
// disable is an error, so that a typo cannot leave a family on.
func Build(disable []string, extra []Family) (*Set, error) {
	fams := Defaults()
	for _, d := range disable {
		i := slices.IndexFunc(fams, func(f Family) bool { return strings.EqualFold(f.Name, d) })
		if i < 0 {
			return nil, fmt.Errorf("disable: unknown family %q", d)
		}
		fams = slices.Delete(fams, i, i+1)
	}
	for _, e := range extra {
		if err := validateFamily(e); err != nil {
			return nil, err
		}
		i := slices.IndexFunc(fams, func(f Family) bool { return strings.EqualFold(f.Name, e.Name) })
		if i >= 0 {
			fams[i] = e
		} else {
			fams = append(fams, e)
		}
	}
	if len(fams) > MaxFamilies {
		return nil, fmt.Errorf("more than %d families", MaxFamilies)
	}
	return compile(fams), nil
}

func validateFamily(f Family) error {
	if n := strings.TrimSpace(f.Name); n == "" || len(n) > maxNameLen || n != f.Name {
		return fmt.Errorf("family name %q must be 1 to %d characters without spaces at the ends", f.Name, maxNameLen)
	}
	total := 0
	for eco, ps := range f.Patterns {
		if !slices.Contains(Ecosystems, eco) {
			return fmt.Errorf("family %q: unknown ecosystem %q", f.Name, eco)
		}
		for _, p := range ps {
			if err := ValidPattern(p); err != nil {
				return fmt.Errorf("family %q: %w", f.Name, err)
			}
		}
		total += len(ps)
	}
	if total == 0 {
		return fmt.Errorf("family %q has no package pattern", f.Name)
	}
	return nil
}

func compile(fams []Family) *Set {
	st := &Set{exact: map[string]string{}}
	for _, f := range fams {
		st.families = append(st.families, f.Name)
		for _, eco := range Ecosystems {
			for _, p := range f.Patterns[eco] {
				base := strings.TrimSuffix(p, "*")
				r := rule{family: f.Name, eco: eco, prefix: base != p, orig: base, text: strings.ToLower(base)}
				st.rules = append(st.rules, r)
				if !r.prefix {
					if _, dup := st.exact[eco+"\x00"+r.text]; !dup {
						st.exact[eco+"\x00"+r.text] = f.Name
					}
				}
			}
		}
	}
	return st
}

// Default is the set of the built-in list.
func Default() *Set { return compile(Defaults()) }

// Families returns the family names in list order.
func (s *Set) Families() []string { return slices.Clone(s.families) }

// Match returns the family of a package of the ecosystem eco (a key of
// Ecosystems), "" when it is no crypto library. An exact pattern wins over a
// prefix; among prefixes the longest wins.
func (s *Set) Match(eco, name string) string {
	if s == nil {
		return ""
	}
	l := strings.ToLower(name)
	if f, ok := s.exact[eco+"\x00"+l]; ok {
		return f
	}
	fam, best := "", -1
	for _, r := range s.rules {
		if r.eco == eco && r.prefix && len(r.text) > best && strings.HasPrefix(l, r.text) {
			fam, best = r.family, len(r.text)
		}
	}
	return fam
}

// MatchImage matches a package of a container image, whose ecosystem is not
// known: every ecosystem is tried in the order of Ecosystems. It returns the
// family and the ecosystem key of the first match.
func (s *Set) MatchImage(name string) (family, eco string) {
	for _, e := range Ecosystems {
		if f := s.Match(e, name); f != "" {
			return f, e
		}
	}
	return "", ""
}

// Range is the half-open name range [Lo, Hi) of an index scan (an exact name is [name, name+"\x01")).
type Range struct{ Lo, Hi string }

// Ranges returns the name ranges to read for the ecosystems in ecos (all when
// empty). Matching ignores case, an index scan does not: each pattern is read
// in lower case, as written in the list and with a capital first letter (the
// forms packages use). Ranges may overlap: the caller counts distinct hosts
// and must still check every name with Match.
func (s *Set) Ranges(ecos ...string) []Range {
	if s == nil {
		return nil
	}
	seen := map[Range]bool{}
	var out []Range
	for _, r := range s.rules {
		if len(ecos) > 0 && !slices.Contains(ecos, r.eco) {
			continue
		}
		for _, v := range []string{r.text, r.orig, strings.ToUpper(r.text[:1]) + r.text[1:]} {
			rg := Range{v, v + "\x01"} // exact name; a package name has no control character
			if r.prefix {
				rg = Range{v, prefixEnd(v)}
			}
			if !seen[rg] {
				seen[rg] = true
				out = append(out, rg)
			}
		}
	}
	return out
}

// prefixEnd is the smallest string greater than every string with prefix p.
func prefixEnd(p string) string {
	b := []byte(p)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1])
		}
	}
	return p + "\xff"
}
