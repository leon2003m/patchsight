package store

import (
	"testing"
	"time"
)

// TestParkCutoffKeptStep: the park cutoff of the kept reads changes once an hour (not once a minute), is never later than the exact
// cutoff (a finding is parked up to one hour late, never early), and is exact with a clock set by SetClock.
func TestParkCutoffKeptStep(t *testing.T) {
	t.Parallel()
	s := cveWorld(t)
	s.SetParkDays(30)
	t0 := time.Date(2026, 12, 3, 10, 5, 7, 0, time.UTC)
	cur := t0
	s.now, s.fakeClock = func() time.Time { return cur }, false
	first := s.parkCutoffKept()
	for _, d := range []time.Duration{time.Minute, 20 * time.Minute, 54 * time.Minute} { // up to 11:00
		cur = t0.Add(d)
		if got := s.parkCutoffKept(); got != first {
			t.Fatalf("after %s the cutoff of the kept reads is %s, want %s", d, got, first)
		}
	}
	cur = t0.Add(56 * time.Minute) // 11:01
	next := s.parkCutoffKept()
	if next == first {
		t.Fatal("the cutoff of the kept reads does not move at the hour")
	}
	for _, d := range []time.Duration{0, 30 * time.Minute, 56 * time.Minute, 3 * time.Hour} {
		cur = t0.Add(d)
		got, exact := s.parkCutoffKept(), s.parkCutoff()
		if got > exact {
			t.Fatalf("after %s the cutoff of the kept reads %s is later than the exact one %s: a finding would be parked early", d, got, exact)
		}
		a, _ := time.Parse(time.RFC3339Nano, got)
		b, _ := time.Parse(time.RFC3339Nano, exact)
		if b.Sub(a) >= time.Hour {
			t.Fatalf("after %s the cutoff of the kept reads %s is an hour or more behind the exact one %s", d, got, exact)
		}
	}
	s.fakeClock = true
	if got, exact := s.parkCutoffKept(), s.parkCutoff(); got != exact {
		t.Fatalf("with SetClock the cutoff is %s, want the exact %s", got, exact)
	}
}
