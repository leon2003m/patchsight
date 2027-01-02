package cryptoscan

import (
	"context"
	//lint:ignore SA1019 test builds a DSA key only so pubkeyOf can name its type, like tls.go
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"

	"patchsight/internal/config"
	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestMacOf(t *testing.T) {
	for in, want := range map[string]string{
		"AES_128_CBC_SHA256": "hmac-sha256", "AES_256_CBC_SHA384": "hmac-sha384", "AES_128_CBC_SHA": "hmac-sha1",
		"RC4_128_MD5": "hmac-md5", "AES_128_GCM": "", "": "", "SHA": "", "AES_SHA_X": "",
	} {
		if got := macOf(in); got != want {
			t.Errorf("macOf(%q) = %q want %q", in, got, want)
		}
	}
}

func TestSSHKexObsTable(t *testing.T) {
	for _, c := range []struct {
		in       string
		ok       bool
		alg      string
		param    string
		bits     int
		category string
	}{
		{"ext-info-s", false, "", "", 0, ""},
		{"EXT-INFO-C", false, "", "", 0, ""},
		{"kex-strict-c-v00@openssh.com", false, "", "", 0, ""},
		{"curve25519-sha256@libssh.org", true, "ecdhe-x25519", "", 0, "kex"},
		{"ecdh-sha2-nistp256", true, "ecdhe-p256", "", 0, "kex"},
		{"ecdh-sha2-nistp521", true, "ecdhe-p521", "", 0, "kex"},
		{"sntrup761x25519-sha512@openssh.com", true, "x25519-sntrup761-hybrid", "", 0, "kex"},
		{"mlkem768x25519-sha256", true, "x25519-mlkem768-hybrid", "", 0, "kex"},
		{"mlkem768nistp256-sha256", true, "p256-mlkem768-hybrid", "", 0, "kex"},
		{"mlkem1024nistp384-sha384", true, "p384-mlkem1024-hybrid", "", 0, "kex"},
		{"diffie-hellman-group-exchange-sha256", true, "dh-exchange", "", 0, "kex"},
		{"diffie-hellman-group1-sha1", true, "dh-1024", "1024", 1024, "kex"},
		{"diffie-hellman-group14-sha256", true, "dh-2048", "2048", 2048, "kex"},
		{"diffie-hellman-group16-sha512", true, "dh-4096", "4096", 4096, "kex"},
		{"diffie-hellman-group18-sha512", true, "dh-8192", "8192", 8192, "kex"},
		{"diffie-hellman-group99-sha1", true, "dh-group99", "", 0, "kex"},
		{"diffie-hellman-group", true, "dh-group", "", 0, "kex"},
		{"rsa1024-sha1", true, "rsa-kex", "1024", 1024, "kex"},
		{"rsa2048-sha256", true, "rsa-kex", "2048", 2048, "kex"},
		{"Weird-New-Kex", true, "kex-weird-new-kex", "", 0, "kex"},
	} {
		t.Run(c.in, func(t *testing.T) {
			o, ok := sshKexObs(c.in)
			if ok != c.ok {
				t.Fatalf("ok = %v", ok)
			}
			if !ok {
				return
			}
			if o.Algorithm != c.alg || o.Param != c.param || o.Bits != c.bits || o.Category != c.category || o.Details != c.in {
				t.Errorf("%+v", o)
			}
		})
	}
}

func TestPubkeyOf(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ed, _, _ := ed25519.GenerateKey(rand.Reader)
	dk := &dsa.PublicKey{Parameters: dsa.Parameters{P: new(big.Int).Lsh(big.NewInt(1), 1023)}}
	for _, c := range []struct {
		name  string
		k     any
		alg   string
		param string
		bits  int
	}{
		{"rsa", &rsa.PublicKey{N: rk.N, E: rk.E}, "rsa", "1024", 1024},
		{"ecdsa", &ek.PublicKey, "ecdsa", "P-384", 384},
		{"ed25519", ed, "ed25519", "", 256},
		{"dsa", dk, "dsa", "1024", 1024},
		{"nil", nil, "unknown", "", 0},
		{"string", "x", "unknown", "", 0},
	} {
		alg, param, bits := pubkeyOf(c.k)
		if alg != c.alg || param != c.param || bits != c.bits {
			t.Errorf("%s: %q %q %d", c.name, alg, param, bits)
		}
	}
}

func TestMatchList(t *testing.T) {
	ip := netip.MustParseAddr("10.1.2.3")
	for _, c := range []struct {
		name string
		list []string
		host string
		want bool
	}{
		{"empty list", nil, "h", false},
		{"cidr hit", []string{"10.1.0.0/16"}, "", true},
		{"cidr miss", []string{"10.2.0.0/16"}, "", false},
		{"bad cidr skipped, later entry used", []string{"10.1.0.0/99", "10.1.2.3"}, "", true},
		{"bad cidr alone", []string{"10.1.0.0/99"}, "", false},
		{"ip hit with spaces", []string{"  10.1.2.3 "}, "", true},
		{"ip miss never matches by name", []string{"10.9.9.9"}, "10.9.9.9", false},
		{"mapped ipv6 form", []string{"::ffff:10.1.2.3"}, "", true},
		{"name case-insensitive", []string{"WEB1.example"}, "web1.example", true},
		{"name needs a name", []string{"web1.example"}, "", false},
		{"other name", []string{"web2"}, "web1", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := matchList(c.list, c.host, ip); got != c.want {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"10.0.0.1": false, "192.168.1.1": false, "127.0.0.1": false, "169.254.1.1": false, "fe80::1": false,
		"100.64.0.1": false, "100.127.255.255": false, "100.128.0.1": true, "100.63.255.255": true,
		"8.8.8.8": true, "2001:db8::1": true, "fd00::1": false,
	} {
		if got := isPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("isPublic(%s) = %v want %v", s, got, want)
		}
	}
}

func TestFromAddress(t *testing.T) {
	var asked string
	resolve := func(res []netip.Addr, err error) func(context.Context, string) ([]netip.Addr, error) {
		return func(_ context.Context, h string) ([]netip.Addr, error) { asked = h; return res, err }
	}
	mk := func(f func(context.Context, string) ([]netip.Addr, error)) *Scanner { return New(Options{Resolve: f}) }
	ctx := context.Background()
	tg := config.CryptoTarget{Name: "n", Host: "::ffff:10.0.0.5", Port: 8443, Proto: "tls"}

	ow := mk(resolve(nil, errors.New("must not be called"))).fromAddress(ctx, store.CryptoOwnerTarget, "n", tg)
	if len(ow.ips) != 1 || ow.ips[0] != netip.MustParseAddr("10.0.0.5") || ow.dnsName != "" || ow.fixedPort != 8443 || ow.fixedProto != "tls" || ow.status != "" || asked != "" {
		t.Errorf("literal: %+v asked=%q", ow, asked)
	}

	tg.Host = "gone.example"
	for name, f := range map[string]func(context.Context, string) ([]netip.Addr, error){
		"error": resolve(nil, errors.New("nxdomain")), "empty": resolve(nil, nil),
	} {
		ow = mk(f).fromAddress(ctx, store.CryptoOwnerTarget, "n", tg)
		if ow.status != store.CryptoHostNoAddr || !strings.Contains(ow.note, "gone.example") || len(ow.ips) != 0 || ow.dnsName != "gone.example" {
			t.Errorf("%s: %+v", name, ow)
		}
	}

	var many []netip.Addr
	for i := 9; i >= 1; i-- { // unsorted, more than the cap of 4
		many = append(many, netip.MustParseAddr(fmt.Sprintf("::ffff:10.0.0.%d", i)))
	}
	ow = mk(resolve(many, nil)).fromAddress(ctx, store.CryptoOwnerTarget, "n", tg)
	want := []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")}
	if !slices.Equal(ow.ips, want) || asked != "gone.example" {
		t.Errorf("ips %v asked %q", ow.ips, asked)
	}
}

func TestClassifyDialAndErrHelpers(t *testing.T) {
	if classifyDial(fmt.Errorf("dial: %w", syscall.ECONNREFUSED)) != outRefused {
		t.Error("wrapped ECONNREFUSED is refused")
	}
	if classifyDial(errors.New("i/o timeout")) != outTimeout || classifyDial(syscall.EHOSTUNREACH) != outTimeout {
		t.Error("other errors are timeout/unreachable")
	}
	pre, hs := errors.New("starttls refused"), errors.New("handshake")
	if got := firstErr(hsResult{}, hsResult{err: hs}, hsResult{preErr: pre}); got != hs {
		t.Errorf("first result with an error wins: %v", got)
	}
	if got := firstErr(hsResult{preErr: pre, err: hs}); got != pre {
		t.Errorf("preErr before err: %v", got)
	}
	if got := firstErr(); got == nil || got.Error() != "handshake failed" {
		t.Errorf("no result: %v", got)
	}
	if got := shortErr(errors.New(strings.Repeat("e", 500))); len(got) != 200 {
		t.Errorf("len %d", len(got))
	}
	if got := shortErr(errors.New("short")); got != "short" {
		t.Errorf("%q", got)
	}
}

func TestHasHostKey(t *testing.T) {
	l := []inventory.CryptoHostKey{{Type: "ED25519"}, {Type: "rsa"}}
	if !hasHostKey(l, "ed25519") || !hasHostKey(l, "RSA") || hasHostKey(l, "dsa") || hasHostKey(nil, "rsa") {
		t.Error("hasHostKey is a case-insensitive type lookup")
	}
}
