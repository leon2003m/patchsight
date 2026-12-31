package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// A host with the helper switched on and no usable result is a WARN with the reason.
func TestRootHelperCheck(t *testing.T) {
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	if d := rootHelperCheck(store.DoctorFacts{}, nil, now); d.Status != docOK {
		t.Fatalf("no helper: %+v", d)
	}
	f := store.DoctorFacts{RootHelpers: []store.HostRootHelper{{Host: "a", State: "ok 12", At: now.Add(-time.Hour)}}}
	if d := rootHelperCheck(f, nil, now); d.Status != docOK {
		t.Fatalf("working: %+v", d)
	}
	f.RootHelpers = append(f.RootHelpers, store.HostRootHelper{Host: "b", State: "missing"},
		store.HostRootHelper{Host: "c", State: "stale 7200"}, store.HostRootHelper{Host: "d", State: "failed time limit"}, store.HostRootHelper{Host: "e", State: store.RootHelperUnknown})
	d := rootHelperCheck(f, nil, now)
	if d.Status != docWarn || d.Next == "" {
		t.Fatalf("broken: %+v", d)
	}
	for _, want := range []string{"4 of 5 hosts", "b: no result file", "c: result is 2h old", "d: failed: time limit", "e: unknown"} {
		if !strings.Contains(d.Fact, want) {
			t.Errorf("fact lacks %q: %s", want, d.Fact)
		}
	}
	if d := rootHelperCheck(store.DoctorFacts{}, errors.New("x"), now); d.Status != docWarn {
		t.Fatalf("unread database: %+v", d)
	}
}

// An "ok" that was reported long ago (collection stopped), is dated in the future or has no time is not a working helper.
func TestRootHelperCheckOldReport(t *testing.T) {
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{now.Add(-48 * time.Hour), now.Add(48 * time.Hour), {}} {
		f := store.DoctorFacts{RootHelpers: []store.HostRootHelper{{Host: "a", State: "ok 12", At: at}}}
		if d := rootHelperCheck(f, nil, now); d.Status != docWarn {
			t.Errorf("%v: %+v", at, d)
		}
	}
}
