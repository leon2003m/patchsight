package collector

import (
	"context"
	"strings"
	"testing"
	"time"
)

// kmodValue is the item as pw-kmod.sh writes it (generated per test).
func kmodValue(generated time.Time) string {
	return `#pw-v1 kmod
{"format":1,"generated":"` + generated.Format(time.RFC3339) + `","modules":[{"name":"ext4","version":"","srcversion":"A1","vermagic":"6.1.0-18-amd64 SMP","path":"/lib/modules/6.1.0-18-amd64/kernel/fs/ext4/ext4.ko","taint":"","owner":""}],"dkms":[],"nics":[],"errors":[]}
`
}

func kmodEnv(t *testing.T, skip map[string]bool) *cryptoEnv {
	e := newCryptoEnv(t, skip)
	e.c.CryptoAgent = false
	e.c.Kmod = true
	return e
}

// A host without a usable kernel module list must be "not covered", never clean.
func TestKmodItemIngestGaps(t *testing.T) {
	ctx := context.Background()
	e := kmodEnv(t, map[string]bool{"4-" + KeyKmod: true})
	e.src.values["1-"+KeyKmod] = kmodValue(e.now.Add(-2 * time.Hour))   // good
	e.src.values["2-"+KeyKmod] = kmodValue(e.now.Add(-100 * time.Hour)) // older than the 48 h default
	e.src.values["3-"+KeyKmod] = kmodValue(e.now.Add(3 * time.Hour))    // dated in the future
	e.once()

	times, err := e.st.KmodScanTimes(ctx)
	if err != nil || len(times) != 1 || times["web1"] == "" {
		t.Fatalf("only web1 has a current list: %v err=%v", times, err)
	}
	gaps, err := e.st.KmodNotCovered(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, g := range gaps {
		got[g.Host] = g.Reason
	}
	if !strings.Contains(got["web2"], "older than the limit") || !strings.Contains(got["web3"], "future") {
		t.Errorf("reasons: %v", got)
	}
	if _, ok := got["web4"]; ok {
		t.Error("web4 never sent the item: no row")
	}

	// The same list again is not stored twice; a later gap on web1 removes the current data.
	e.once()
	e.src.unsupported["1-"+KeyKmod] = true
	e.once()
	times, _ = e.st.KmodScanTimes(ctx)
	if len(times) != 0 {
		t.Errorf("web1 data must not stay current after the item failed: %v", times)
	}
}

// Malformed, empty, huge and unicode values are never taken as clean data.
func TestKmodItemMalformed(t *testing.T) {
	good := kmodValue(time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC))
	cases := []struct {
		name, val, want string
	}{
		{"garbage", "not a header\n{}", "unreadable"},
		{"script failed", "pw-kmod.sh failed with exit status 3", "agent script"},
		{"unknown format", strings.Replace(good, `"format":1`, `"format":99`, 1), "format version"},
		{"cut json", good[:len(good)/2], ""},
		{"unicode", "#pw-v1 kmod\n{\"format\":1,\"generated\":\"\u202eä\"}", ""},
		{"huge", "#pw-v1 kmod\n" + strings.Repeat("x", 2<<20), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := kmodEnv(t, map[string]bool{"2-" + KeyKmod: true, "3-" + KeyKmod: true, "4-" + KeyKmod: true})
			e.src.values["1-"+KeyKmod] = tc.val
			e.once()
			times, _ := e.st.KmodScanTimes(context.Background())
			if len(times) != 0 {
				t.Fatalf("a bad item must give no current list: %v", times)
			}
			gaps, _ := e.st.KmodNotCovered(context.Background())
			if len(gaps) != 1 || gaps[0].Host != "web1" || !strings.Contains(gaps[0].Reason, tc.want) {
				t.Errorf("want a gap on web1 containing %q: %+v", tc.want, gaps)
			}
		})
	}
}

func TestKmodItemOffByDefault(t *testing.T) {
	e := kmodEnv(t, nil)
	e.c.Kmod = false
	e.src.values["1-"+KeyKmod] = kmodValue(e.now)
	e.once()
	if times, _ := e.st.KmodScanTimes(context.Background()); len(times) != 0 {
		t.Errorf("with [kmod] off the item must not be read: %v", times)
	}
}
