package config

import (
	"strings"
	"testing"
)

func TestCryptographyNames(t *testing.T) {
	c, err := loadCryptoCfg(t, "[cryptography]\nenabled = true\nconcurrency = 7\n[[cryptography.rule]]\ncategory = \"kex\"\nseverity = \"HIGH\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Crypto.Enabled || c.Crypto.Concurrency != 7 || len(c.Crypto.Rules) != 1 {
		t.Errorf("new name not applied: %+v", c.Crypto)
	}
	c, err = loadCryptoCfg(t, "[crypto]\nenabled = true\nconcurrency = 9\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Crypto.Enabled || c.Crypto.Concurrency != 9 {
		t.Errorf("old name not applied: %+v", c.Crypto)
	}
	if _, err = loadCryptoCfg(t, "[crypto]\nenabled = true\n[cryptography]\nenabled = true\n"); err == nil || !strings.Contains(err.Error(), "both set") {
		t.Errorf("both names must fail, got %v", err)
	}
	if _, err = loadCryptoCfg(t, "[crypto_libs]\n[cryptography_libs]\n"); err == nil || !strings.Contains(err.Error(), "both set") {
		t.Errorf("both libs names must fail, got %v", err)
	}
	if _, err = loadCryptoCfg(t, "[crypto_libs]\n"); err != nil {
		t.Errorf("old libs name: %v", err)
	}
	if _, err = loadCryptoCfg(t, "[cryptography_libs]\n"); err != nil {
		t.Errorf("new libs name: %v", err)
	}
}
