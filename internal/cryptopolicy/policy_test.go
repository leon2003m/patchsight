package cryptopolicy

import (
	"strings"
	"testing"
)

func TestDefaultRules(t *testing.T) {
	p := Default()
	cases := []struct {
		cat, alg, param string
		bits            int
		want            string
		qv              bool
	}{
		{CatPubkey, "rsa", "1024", 1024, High, true},
		{CatPubkey, "rsa", "2048", 2048, Medium, true},
		{CatPubkey, "rsa", "3072", 3072, Medium, true},
		{CatPubkey, "rsa", "", 0, Medium, true}, // unknown size is flagged, never clean
		{CatPubkey, "dsa", "1024", 1024, High, false},
		{CatPubkey, "ecdsa", "P-256", 256, Medium, true},
		{CatPubkey, "ed25519", "", 256, Medium, true},
		{CatSignature, "sha1-rsa", "", 0, High, false},
		{CatSignature, "md5-rsa", "", 0, High, false},
		{CatSignature, "ssh-rsa", "", 0, High, false},
		{CatSignature, "sha256-rsa", "", 0, Medium, true},
		{CatSignature, "ecdsa-sha256", "", 0, Medium, true},
		{CatKex, "rsa-static", "", 0, High, true},
		{CatKex, "dh-1024", "1024", 1024, High, true},
		{CatKex, "dh-2048", "2048", 2048, Medium, true},
		{CatKex, "ecdhe-x25519", "", 0, Medium, true},
		{CatKex, "mlkem768-hybrid", "", 0, Info, false},
		{CatCipher, "rc4", "", 0, High, false},
		{CatCipher, "3des", "", 0, High, false},
		{CatCipher, "aes128-cbc", "", 0, Low, false},
		{CatMAC, "hmac-sha1", "", 0, Low, false},
		{CatProtocol, "tls1.0", "", 0, High, false},
		{CatProtocol, "tls1.2", "", 0, "", false},
		{CatProtocol, "ssh1", "", 0, High, false},
	}
	for _, c := range cases {
		v := p.Eval(c.cat, c.alg, c.param, c.bits)
		if v.Severity != c.want {
			t.Errorf("%s/%s/%s/%d: got %q want %q", c.cat, c.alg, c.param, c.bits, v.Severity, c.want)
		}
		if got := strings.Contains(v.Tags, ","+TagQuantum+","); got != c.qv {
			t.Errorf("%s/%s: quantum tag %v want %v", c.cat, c.alg, got, c.qv)
		}
	}
}

func TestUserRuleOverridesAndHash(t *testing.T) {
	d := Default()
	p, err := New([]Rule{{ID: "p256", Category: CatPubkey, Algorithm: "ecdsa", Param: "p-256", Severity: High, Reason: "owner decision"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if v := p.Eval(CatPubkey, "ecdsa", "P-256", 256); v.Severity != High || v.Rule != "p256" {
		t.Fatalf("user rule did not win: %+v", v)
	}
	if v := p.Eval(CatPubkey, "ecdsa", "P-384", 384); v.Severity != Medium {
		t.Fatalf("other curve changed: %+v", v)
	}
	if p.Hash() == d.Hash() {
		t.Fatal("hash must change with the rules")
	}
	if _, err := New([]Rule{{Category: "nope", Severity: High}}, false); err == nil {
		t.Fatal("bad category must fail")
	}
	if _, err := New([]Rule{{Category: CatKex, Severity: "UNKNOWN"}}, false); err == nil {
		t.Fatal("UNKNOWN is not a rule severity")
	}
	r, _ := New(nil, true)
	if v := r.Eval(CatPubkey, "rsa", "1024", 1024); v.Rank != 0 {
		t.Fatal("replace drops the defaults")
	}
}
