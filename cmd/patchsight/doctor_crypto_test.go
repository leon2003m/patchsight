package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

func TestCryptoCheck(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	on := config.Crypto{Enabled: true, Interval: config.Duration{Duration: 24 * time.Hour}}
	cases := []struct {
		name string
		c    config.Crypto
		f    store.DoctorFacts
		err  error
		want string
	}{
		{"off", config.Crypto{}, store.DoctorFacts{}, nil, docOK},
		{"never ran", on, store.DoctorFacts{}, nil, docWarn},
		{"db unread", on, store.DoctorFacts{}, errors.New("x"), docWarn},
		{"fresh", on, store.DoctorFacts{CryptoRunEnd: now.Add(-time.Hour), CryptoOwners: 5, CryptoHigh: 1}, nil, docOK},
		{"late", on, store.DoctorFacts{CryptoRunEnd: now.Add(-72 * time.Hour)}, nil, docWarn},
		{"run error", on, store.DoctorFacts{CryptoRunEnd: now.Add(-time.Hour), CryptoRunError: "2 results could not be stored"}, nil, docWarn},
	}
	for _, c := range cases {
		if got := cryptoCheck(c.c, c.f, c.err, now); got.Status != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, got.Status, got.Fact, c.want)
		}
	}
}

func TestCryptoCheckNamesNotCovered(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	on := config.Crypto{Enabled: true, Interval: config.Duration{Duration: 24 * time.Hour}}
	f := store.DoctorFacts{CryptoRunEnd: now.Add(-time.Hour), CryptoOwners: 15, CryptoUnknown: 12,
		CryptoNotCovered: []store.CryptoNotCovered{
			{OwnerKind: store.CryptoOwnerHost, Owner: "web1", Probed: 3, Note: "no port answered"},
			{OwnerKind: "target", Owner: "vpn.example.test", Status: "no-address"},
		}}
	got := cryptoCheck(on, f, nil, now).Fact
	for _, w := range []string{"12 not covered [", "web1 probed without a usable result: no port answered",
		"vpn.example.test (target) not probed yet: no-address", "; and 10 more]"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
	f.CryptoUnknown, f.CryptoNotCovered = 0, nil
	if got := cryptoCheck(on, f, nil, now).Fact; strings.Contains(got, "[") {
		t.Errorf("list without owners: %q", got)
	}
}

func TestCryptoProbeWarn(t *testing.T) {
	ok := docCheck{Status: docOK, Fact: "crypto inventory: last run 1h ago"}
	f, tr := false, true
	got := cryptoProbeWarn(config.Crypto{Enabled: true, NetworkProbe: &tr}, ok)
	if got.Status != docWarn || !strings.Contains(got.Fact, config.ProbeOnWarning) || got.Next == "" {
		t.Errorf("network_probe = true must warn: %+v", got)
	}
	for _, v := range []*bool{nil, &f} {
		if got := cryptoProbeWarn(config.Crypto{Enabled: true, NetworkProbe: v}, ok); got != ok {
			t.Errorf("probe off must not warn: %+v", got)
		}
	}
	if got := cryptoProbeWarn(config.Crypto{NetworkProbe: &tr}, ok); got != ok {
		t.Errorf("crypto off must not warn: %+v", got)
	}
}

// With the probe off, the next step never tells the operator to wait for or open a port for the probe.
func TestCryptoCheckNextWithoutProbe(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	on := config.Crypto{Enabled: true, Interval: config.Duration{Duration: 24 * time.Hour}}
	for name, f := range map[string]store.DoctorFacts{
		"never ran": {},
		"late":      {CryptoRunEnd: now.Add(-72 * time.Hour)},
		"gap":       {CryptoRunEnd: now.Add(-time.Hour), CryptoUnknown: 1},
	} {
		got := cryptoCheck(on, f, nil, now)
		if got.Status != docWarn || strings.Contains(got.Next, "probe") || strings.Contains(got.Next, "scanner is late") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Owner names and probe notes come from hosts: escape sequences, control and
// bidi characters must not reach the operator terminal.
func TestDoctorTextHasNoEscapes(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	on := config.Crypto{Enabled: true, Interval: config.Duration{Duration: 24 * time.Hour}}
	f := store.DoctorFacts{CryptoRunEnd: now.Add(-time.Hour), CryptoOwners: 3, CryptoUnknown: 1, CryptoOffline: 1,
		CryptoOfflineNames: []string{"off\x1b]0;pwned\x07line"},
		CryptoNotCovered: []store.CryptoNotCovered{
			{OwnerKind: store.CryptoOwnerHost, Owner: "web\x1b[2J\x1b[31m1\u202e", Probed: 1, Note: "bad\x1b[1;1Hnote\x00\x08\nend"},
		}}
	got := cryptoCheck(on, f, nil, now).Fact
	for _, bad := range []string{"\x1b", "\x07", "\x00", "\x08", "\n", "\u202e", "[2J", "[31m", "pwned"} {
		if strings.Contains(got, bad) {
			t.Errorf("fact has %q: %q", bad, got)
		}
	}
	for _, w := range []string{"web1 probed", "badnote end", "offline [offline"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
	if got := oneLine("a\x1b[0m\tb\r\nc"); got != "a b c" {
		t.Errorf("oneLine = %q", got)
	}
}
