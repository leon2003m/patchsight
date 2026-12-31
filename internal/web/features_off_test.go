package web

import (
	"strings"
	"testing"
)

func TestCryptoFirmwareOffHidesEverything(t *testing.T) {
	t.Parallel()
	e := setupFeatures(t, false, true, "", true)
	seedCrypto(t, e.st, "web1")
	for _, p := range []string{"/", "/hosts", "/hosts/web1"} {
		b := cryptoGet(t, e, p)
		for _, bad := range []string{`href="/cryptography`, `href="/firmware`, "Cryptography inventory", `id="crypto"`, `id="firmware"`} {
			if strings.Contains(b, bad) {
				t.Errorf("%s shows %q with crypto and firmware off", p, bad)
			}
		}
	}
	for _, p := range []string{"/cryptography", "/cryptography/libraries", "/cryptography/library", "/cryptography/endpoints/1", "/crypto", "/crypto/libraries", "/crypto/library", "/crypto/endpoints/1", "/firmware"} {
		if w := do(e, "GET", p, viewer, nil); w.Code != 404 {
			t.Errorf("GET %s with the feature off: status %d, want 404", p, w.Code)
		}
	}
	on := setup(t, false)
	b := cryptoGet(t, on, "/")
	if !strings.Contains(b, `href="/cryptography"`) || !strings.Contains(b, `href="/firmware"`) {
		t.Error("nav lacks Crypto or Firmware with the features on")
	}
}
