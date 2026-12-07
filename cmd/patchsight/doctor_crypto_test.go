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
	implicit := config.Crypto{Enabled: true}
	got := cryptoProbeWarn(implicit, ok)
	if got.Status != docWarn || !strings.Contains(got.Fact, config.ProbeImplicitWarning) || got.Next == "" {
		t.Errorf("network_probe not set must warn: %+v", got)
	}
	f, tr := false, true
	for _, v := range []*bool{&f, &tr} {
		if got := cryptoProbeWarn(config.Crypto{Enabled: true, NetworkProbe: v}, ok); got != ok {
			t.Errorf("explicit value must not warn: %+v", got)
		}
	}
	if got := cryptoProbeWarn(config.Crypto{}, ok); got != ok {
		t.Errorf("crypto off must not warn: %+v", got)
	}
}
