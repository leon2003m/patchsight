package statusapi

import (
	"context"
	"os"
	"testing"
	"time"

	"patchsight/internal/store"
)

func cryptoHealth(f store.CryptoFleet, run store.CryptoRunInfo) Health {
	return Health{Crypto: func(context.Context, store.Scope) (store.CryptoFleet, store.CryptoRunInfo, error) { return f, run, nil }}
}

// The crypto object is absent when the inventory is off, and its bytes are pinned when on.
func TestCryptoObjectGolden(t *testing.T) {
	src := fakeSrc{}
	if body := do(Handler(src, Health{}, fixed), "GET", "/api/v1/status").Body.String(); contains(body, `"crypto"`) {
		t.Fatalf("crypto object must be absent when off: %s", body)
	}
	f := store.CryptoFleet{Hosts: map[string]int{"HIGH": 2, "MEDIUM": 30, "LOW": 1, "UNKNOWN": 4}, Unprobed: 3, UnknownTotal: 7, QVNoPQ: 55, RSAEndpoints: 9}
	run := store.CryptoRunInfo{End: "2026-11-08T08:00:00Z"}
	got := do(Handler(src, cryptoHealth(f, run), fixed), "GET", "/api/v1/status").Body.Bytes()
	const path = "testdata/status_crypto.golden.json"
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("crypto status changed:\n got %s\nwant %s", got, want)
	}
	// never run: null, and unknown counts the not yet probed hosts
	o := convertCrypto(f, store.CryptoRunInfo{}, time.Now())
	if o.LastRunAt != nil || o.UnknownHosts != 7 || o.HighHosts != 2 {
		t.Errorf("never run: %+v", o)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
