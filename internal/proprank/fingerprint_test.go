package proprank

import (
	"context"
	"errors"
	"testing"
)

type errSource struct{}

func (errSource) Signals(context.Context, []string, []string) (Signals, error) {
	return Signals{}, errors.New("feed down")
}

type fpSource struct{ errSource }

func (fpSource) Fingerprint(context.Context, []string) (string, error) { return "fp", nil }

type sigSource struct{ s Signals }

func (v sigSource) Signals(context.Context, []string, []string) (Signals, error) { return v.s, nil }

func TestFingerprintOf(t *testing.T) {
	ctx := context.Background()
	if got, err := fingerprintOf(ctx, nil, nil); got != "off" || err != nil {
		t.Errorf("no source: %q %v", got, err)
	}
	if _, err := fingerprintOf(ctx, errSource{}, nil); err == nil {
		t.Error("a source error must not give a fingerprint (the ranks would never refresh)")
	}
	if got, _ := fingerprintOf(ctx, fpSource{}, nil); got != "fp" {
		t.Errorf("a Fingerprinter must be used: %q", got)
	}
	a, _ := fingerprintOf(ctx, sigSource{Signals{KEVState: "ok", Exposure: map[string]string{"h": "public"}}}, nil)
	b, _ := fingerprintOf(ctx, sigSource{Signals{KEVState: "ok", Exposure: map[string]string{"h": "public"}}}, nil)
	if a == "" || a != b {
		t.Errorf("same inputs, same fingerprint: %q %q", a, b)
	}
}

// Every input of the ranking must change the fingerprint, or stored ranks would go stale.
func TestSignalsFingerprintSensitivity(t *testing.T) {
	mk := func() Signals {
		return Signals{KEVState: "ok", KEVDate: "d1", EPSSState: "ok", EPSSDate: "d2", ExposureOn: true, ExposureGenerated: "g",
			Exposure: map[string]string{"a": "public", "b": "internal"}}
	}
	want := SignalsFingerprint(mk())
	mods := map[string]func(s *Signals){
		"kev state":  func(s *Signals) { s.KEVState = "stale" },
		"kev date":   func(s *Signals) { s.KEVDate = "x" },
		"epss state": func(s *Signals) { s.EPSSState = "off" },
		"epss date":  func(s *Signals) { s.EPSSDate = "x" },
		"exp on":     func(s *Signals) { s.ExposureOn = false },
		"exp gen":    func(s *Signals) { s.ExposureGenerated = "x" },
		"exp level":  func(s *Signals) { s.Exposure["a"] = "internal" },
		"exp host":   func(s *Signals) { delete(s.Exposure, "b") },
	}
	for name, mod := range mods {
		s := mk()
		mod(&s)
		if SignalsFingerprint(s) == want {
			t.Errorf("%s does not change the fingerprint", name)
		}
	}
	for i := 0; i < 20; i++ {
		if SignalsFingerprint(mk()) != want {
			t.Fatal("fingerprint depends on map order")
		}
	}
}
