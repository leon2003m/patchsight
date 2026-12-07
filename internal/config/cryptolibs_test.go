package config

import (
	"strings"
	"testing"

	"patchsight/internal/cryptolibs"
)

func TestCryptoLibsConfig(t *testing.T) {
	c, err := Load(write(t, slaBase))
	if err != nil {
		t.Fatal(err)
	}
	set, err := c.CryptoLibs.Set()
	if err != nil || set.Match(cryptolibs.EcoOS, "libssl3") != "OpenSSL" {
		t.Fatalf("defaults: %v", err)
	}
	c, err = Load(write(t, slaBase+`[crypto_libs]
disable = ["Botan"]
[[crypto_libs.family]]
name = "Custom"
os = ["mycrypt*"]
pypi = ["mycrypt-py"]
`))
	if err != nil {
		t.Fatal(err)
	}
	set, _ = c.CryptoLibs.Set()
	if set.Match(cryptolibs.EcoOS, "mycrypt-lib") != "Custom" || set.Match(cryptolibs.EcoPyPI, "mycrypt-py") != "Custom" || set.Match(cryptolibs.EcoOS, "libbotan-2") != "" {
		t.Error("changes not applied")
	}
	for name, tc := range map[string]struct{ in, want string }{
		"unknown family": {"[crypto_libs]\ndisable = [\"Nope\"]\n", "unknown family"},
		"bad pattern":    {"[[crypto_libs.family]]\nname = \"X\"\nos = [\"a*b\"]\n", "not valid"},
		"empty family":   {"[[crypto_libs.family]]\nname = \"X\"\n", "no package pattern"},
		"unknown key":    {"[crypto_libs]\nenable = true\n", "enable"},
	} {
		if _, err := Load(write(t, slaBase+tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
