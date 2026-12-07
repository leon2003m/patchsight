package cryptolibs

import (
	"strings"
	"testing"
)

func TestDefaultsAreValid(t *testing.T) {
	for _, f := range Defaults() {
		if err := validateFamily(f); err != nil {
			t.Errorf("%v", err)
		}
	}
}

func TestMatch(t *testing.T) {
	s := Default()
	for _, c := range []struct{ eco, name, fam string }{
		// deb, rpm and apk names
		{EcoOS, "libssl3", "OpenSSL"}, {EcoOS, "libssl1.1", "OpenSSL"}, {EcoOS, "openssl", "OpenSSL"}, {EcoOS, "openssl-libs", "OpenSSL"},
		{EcoOS, "libcrypto3", "OpenSSL"}, {EcoOS, "libgnutls30", "GnuTLS"}, {EcoOS, "gnutls", "GnuTLS"}, {EcoOS, "libgcrypt20", "libgcrypt"},
		{EcoOS, "libnss3", "NSS"}, {EcoOS, "nss", "NSS"}, {EcoOS, "libressl", "LibreSSL"}, {EcoOS, "wolfssl", "wolfSSL"},
		{EcoOS, "libmbedtls14", "mbed TLS"}, {EcoOS, "libsodium23", "libsodium"}, {EcoOS, "libnettle8", "Nettle"}, {EcoOS, "libbotan-2-19", "Botan"},
		{EcoOS, "libcrypto++8", "Crypto++"}, {EcoOS, "openssh-server", "OpenSSH"}, {EcoOS, "openssh-client", "OpenSSH"}, {EcoOS, "liboqs0", "liboqs"},
		{EcoOS, "LibSSL3", "OpenSSL"}, // any case
		{EcoOS, "curl", ""}, {EcoOS, "ring", ""}, {EcoOS, "cryptography", ""},
		// language packages
		{EcoPyPI, "cryptography", "Python cryptography"}, {EcoPyPI, "pycryptodome", "Python cryptography"}, {EcoPyPI, "pyopenssl", "Python cryptography"},
		{EcoNPM, "node-forge", "Node crypto"}, {EcoNPM, "jsrsasign", "Node crypto"}, {EcoComposer, "phpseclib/phpseclib", "PHP crypto"},
		{EcoJava, "bcprov-jdk18on", "Bouncy Castle"}, {EcoGo, "golang.org/x/crypto", "Go crypto"}, {EcoCargo, "ring", "Rust crypto"},
		{EcoCargo, "rustls", "Rust crypto"}, {EcoNuGet, "BouncyCastle.Cryptography", "Bouncy Castle"}, {EcoPyPI, "requests", ""},
	} {
		if got := s.Match(c.eco, c.name); got != c.fam {
			t.Errorf("%s %s: %q, want %q", c.eco, c.name, got, c.fam)
		}
	}
	if f, e := s.MatchImage("golang.org/x/crypto"); f != "Go crypto" || e != EcoGo {
		t.Errorf("image go: %s %s", f, e)
	}
	if f, e := s.MatchImage("libssl3"); f != "OpenSSL" || e != EcoOS {
		t.Errorf("image os: %s %s", f, e)
	}
	if f, _ := s.MatchImage("org.bouncycastle:bcprov-jdk15on"); f != "Bouncy Castle" {
		t.Errorf("image jar: %s", f)
	}
}

func TestRangesCoverMatches(t *testing.T) {
	s := Default()
	in := func(name string, rs []Range) bool {
		for _, r := range rs {
			if name >= r.Lo && name < r.Hi {
				return true
			}
		}
		return false
	}
	rs := s.Ranges(EcoOS)
	for _, n := range []string{"libssl3", "libssl-dev", "openssl", "openssh-server", "libgnutls30"} {
		if !in(n, rs) {
			t.Errorf("%s not in ranges", n)
		}
	}
	if in("opensslx", rs) || in("curl", rs) {
		t.Error("exact or unrelated name inside a range")
	}
	if !in("pyOpenSSL", s.Ranges(EcoPyPI)) {
		t.Error("pyOpenSSL (as written) not in ranges")
	}
}

func TestBuild(t *testing.T) {
	s, err := Build([]string{"botan"}, []Family{
		{Name: "OpenSSL", Patterns: map[string][]string{EcoOS: {"openssl-fips*"}}}, // replaces
		{Name: "Custom", Patterns: map[string][]string{EcoOS: {"mycrypt"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.Match(EcoOS, "libbotan-2") != "" || s.Match(EcoOS, "libssl3") != "" || s.Match(EcoOS, "openssl-fips-provider") != "OpenSSL" || s.Match(EcoOS, "mycrypt") != "Custom" {
		t.Error("merge")
	}
	one := func(p ...string) []Family { return []Family{{Name: "X", Patterns: map[string][]string{EcoOS: p}}} }
	for name, c := range map[string]struct {
		dis   []string
		extra []Family
	}{
		"unknown disable": {dis: []string{"Nope"}},
		"no patterns":     {extra: []Family{{Name: "X"}}},
		"bad eco":         {extra: []Family{{Name: "X", Patterns: map[string][]string{"rpm": {"a1"}}}}},
		"mid star":        {extra: one("a*b")},
		"short prefix":    {extra: one("a*")},
		"bare star":       {extra: one("*")},
		"long":            {extra: one(strings.Repeat("a", 200))},
		"empty name":      {extra: []Family{{Name: " ", Patterns: map[string][]string{EcoOS: {"abc"}}}}},
	} {
		if _, err := Build(c.dis, c.extra); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseQuery(t *testing.T) {
	for in, want := range map[string]Query{
		"openssl":           {Text: "openssl"},
		"OpenSSL < 3.0.13":  {"openssl", "<", "3.0.13"},
		"openssl<=3.0.13":   {"openssl", "<=", "3.0.13"},
		"openssl >= 1.1.1":  {"openssl", ">=", "1.1.1"},
		"openssl = 3.0.11":  {"openssl", "=", "3.0.11"},
		"openssl == 3.0.11": {"openssl", "=", "3.0.11"},
		"openssl 3.0.11":    {"openssl", "=", "3.0.11"},
		"< 3.0.13":          {"", "<", "3.0.13"},
		"openssl <":         {Text: "openssl"},
		"mbed tls":          {Text: "mbed tls"},
		"":                  {},
	} {
		if got := ParseQuery(in); got != want {
			t.Errorf("%q: %+v, want %+v", in, got, want)
		}
	}
}
