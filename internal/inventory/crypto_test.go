package inventory

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// goodCrypto is a small item as pw-crypto-scan.sh writes it.
const goodCrypto = `#pw-v1 crypto
{"format":1,"generated":"2026-12-06T02:00:00Z","openssl":{"present":true,"version":"OpenSSL 3.0.11 19 Sep 2023","config_found":true,"seclevel":2,"settings":[{"k":"MinProtocol","v":"TLSv1.2"}],"crypto_policy":""},"ssh":{"present":true,"ports":[22],"kex":["curve25519-sha256"],"ciphers":["aes256-gcm@openssh.com"],"macs":["hmac-sha2-256"],"hostkeyalgorithms":["ssh-ed25519"],"pubkeyacceptedalgorithms":["ssh-ed25519"],"hostkeys":[{"type":"ed25519","bits":256,"fp":"ab"}]},"tls":{"ports_total":1,"ports_tested":1,"handshakes":12,"untested_versions":["ssl3.0"],"plain_ports":[3306],"endpoints":[{"port":443,"addr":"*","starttls":"","status":"ok","reason":"","versions":["tls1.2","tls1.3"],"suites":[{"v":"tls1.2","s":"TLS_DHE_RSA_WITH_AES_256_GCM_SHA384","t":"DH, 2048 bits"}],"groups":["X25519"],"chain":[{"alg":"rsa","bits":2048,"curve":"","sigalg":"sha256WithRSAEncryption","fp":"cd","subject":"CN=a","issuer":"CN=a","sans":[],"not_after":"Dec  8 00:12:29 2026 GMT"}],"notes":[]}]},"certfiles":[],"errors":[]}
`

func TestParseCryptoGood(t *testing.T) {
	c, err := ParseCrypto(goodCrypto)
	if err != nil {
		t.Fatal(err)
	}
	if c.GeneratedAt.Format("2006-01-02T15:04:05Z") != "2026-12-06T02:00:00Z" || c.OpenSSL.SecLevel == nil || *c.OpenSSL.SecLevel != 2 ||
		c.SSH.Kex[0] != "curve25519-sha256" || c.TLS.Endpoints[0].Suites[0].Temp != "DH, 2048 bits" || c.TLS.Endpoints[0].Chain[0].Bits != 2048 {
		t.Errorf("parsed %+v", c)
	}
	// compressed through pw-compress.sh: the same value
	c2, err := ParseCrypto(wrap(t, goodCrypto))
	if err != nil || c2.TLS.Endpoints[0].Port != 443 {
		t.Fatalf("compressed: %v", err)
	}
}

func TestParseCryptoRejects(t *testing.T) {
	json := strings.TrimPrefix(goodCrypto, "#pw-v1 crypto\n")
	cases := map[string]struct {
		in   string
		want error
	}{
		"no header":      {json, ErrBadHeader},
		"wrong header":   {"#pw-v1 lang\n" + json, ErrBadHeader},
		"empty":          {"", ErrBadHeader},
		"not json":       {"#pw-v1 crypto\n{broken", ErrBadHeader},
		"format 2":       {"#pw-v1 crypto\n" + strings.Replace(json, `"format":1`, `"format":2`, 1), ErrCryptoFormat},
		"no format":      {"#pw-v1 crypto\n" + strings.Replace(json, `"format":1,`, ``, 1), ErrCryptoFormat},
		"bad time":       {"#pw-v1 crypto\n" + strings.Replace(json, "2026-12-06T02:00:00Z", "yesterday", 1), ErrBadHeader},
		"bad port":       {"#pw-v1 crypto\n" + strings.Replace(json, `"port":443`, `"port":70000`, 1), ErrBadHeader},
		"cut off":        {goodCrypto + strings.Repeat(" ", TruncatedAtBytes), ErrTruncated},
		"agent failure":  {"pw-crypto.sh failed with exit status 1", ErrBadHeader},
		"too many ports": {"#pw-v1 crypto\n" + strings.Replace(json, `"endpoints":[`, `"endpoints":[`+strings.Repeat(`{"port":1,"status":"ok"},`, MaxCryptoPorts+1), 1), ErrTooManyRows},
	}
	for name, c := range cases {
		if _, err := ParseCrypto(c.in); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
}

func TestParseCryptoClipsText(t *testing.T) {
	long := strings.Repeat("a", 5000)
	in := "#pw-v1 crypto\n" + strings.Replace(strings.TrimPrefix(goodCrypto, "#pw-v1 crypto\n"), "CN=a", long, 1)
	c, err := ParseCrypto(in)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(c.TLS.Endpoints[0].Chain[0].Subject); n > maxCryptoString {
		t.Errorf("subject not clipped: %d", n)
	}
}

func TestParseCryptoCapsAndCleans(t *testing.T) {
	body := strings.TrimPrefix(goodCrypto, "#pw-v1 crypto\n")
	many := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"` + f(i) + `"`)
		}
		return b.String()
	}
	cases := []struct {
		name  string
		old   string
		new   string
		check func(t *testing.T, c CryptoScan)
	}{
		{"huge untested versions", `"untested_versions":["ssl3.0"]`, `"untested_versions":[` + many(20000, func(i int) string {
			if i%2 == 0 {
				return ""
			}
			return "v" + strings.Repeat("x", i%40)
		}) + `]`, func(t *testing.T, c CryptoScan) {
			if n := len(c.TLS.UntestedVersions); n == 0 || n > maxCryptoShortList {
				t.Errorf("untested versions: %d", n)
			}
			for _, v := range c.TLS.UntestedVersions {
				if v == "" {
					t.Error("empty entry kept")
				}
			}
		}},
		{"many sans", `"sans":[]`, `"sans":[` + many(5000, func(i int) string { return "h" + strings.Repeat("a", i%10) }) + `]`, func(t *testing.T, c CryptoScan) {
			if n := len(c.TLS.Endpoints[0].Chain[0].SANs); n != MaxCryptoSANs {
				t.Errorf("sans: %d", n)
			}
		}},
		{"many notes", `"notes":[]`, `"notes":[` + many(5000, func(i int) string { return "n" + strings.Repeat("b", i%50) }) + `]`, func(t *testing.T, c CryptoScan) {
			if n := len(c.TLS.Endpoints[0].Notes); n > maxCryptoShortList {
				t.Errorf("notes: %d", n)
			}
		}},
		{"control and bidi characters", `"subject":"CN=a"`, `"subject":"CN=a\u202eevil\u0007\u0000\n\u2066x"`, func(t *testing.T, c CryptoScan) {
			if got := c.TLS.Endpoints[0].Chain[0].Subject; got != "CN=aevilx" {
				t.Errorf("subject = %q", got)
			}
		}},
		{"multibyte at the cut", `"subject":"CN=a"`, `"subject":"` + strings.Repeat("a", maxCryptoString-1) + `éé"`, func(t *testing.T, c CryptoScan) {
			got := c.TLS.Endpoints[0].Chain[0].Subject
			if len(got) > maxCryptoString || !utf8.ValidString(got) {
				t.Errorf("bad cut: len %d valid %v", len(got), utf8.ValidString(got))
			}
		}},
		{"weak finding kept", `"bits":2048,"curve"`, `"bits":512,"curve"`, func(t *testing.T, c CryptoScan) {
			if c.TLS.Endpoints[0].Chain[0].Bits != 512 {
				t.Error("bits changed")
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(body, tc.old) {
				t.Fatalf("fixture lacks %s", tc.old)
			}
			start := time.Now()
			c, err := ParseCrypto(wrap(t, "#pw-v1 crypto\n"+strings.Replace(body, tc.old, tc.new, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("slow: %v", d)
			}
			tc.check(t, c)
		})
	}
}

func TestCutRunes(t *testing.T) {
	for _, tc := range []struct {
		in   string
		n    int
		want string
	}{{"abc", 5, "abc"}, {"abcdef", 3, "abc"}, {"aé", 2, "a"}, {"aé", 3, "aé"}, {"éé", 3, "é"}} {
		if got := cutRunes(tc.in, tc.n); got != tc.want {
			t.Errorf("cutRunes(%q,%d) = %q, want %q", tc.in, tc.n, got, tc.want)
		}
	}
}
