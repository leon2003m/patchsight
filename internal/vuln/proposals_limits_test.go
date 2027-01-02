package vuln

import (
	"context"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A finding that vanished because Trivy could not judge (a release the DB does
// not know, a dropped report entry) must not verify a proposal as fixed.
func TestNoVerifiedFixedWhileTheScanIsLimited(t *testing.T) {
	for name, limit := range map[string]func(*fakeEngine, bool){
		"os-unknown":        func(e *fakeEngine, on bool) { e.unknownRelease = on },
		"os-eol":            func(e *fakeEngine, on bool) { e.eosl = on },
		"findings-rejected": func(e *fakeEngine, on bool) { e.rejected = map[bool]int{true: 1}[on] },
	} {
		t.Run(name, func(t *testing.T) {
			sc, eng, st, clock := newScanner(t)
			ctx := context.Background()
			var snap store.HostSnapshot
			proposalFlow(t, sc, st, clock, &snap)
			// The package set changes, a newer list arrives, and Trivy reports nothing: but it could not judge.
			eng.out = nil
			limit(eng, true)
			snap = host("a", inventory.OS{ID: "debian", Version: "12"}, "6")
			*clock = clock.Add(time.Minute)
			snap.PackagesAt = *clock
			_ = st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap})
			sc.Once(ctx)
			if s := state(t, st); s != store.StateAwaitingRescan {
				t.Fatalf("a limited scan verified the proposal: %s", s)
			}
			// Same input, nothing new: the stored limited result must not verify it either.
			sc.Once(ctx)
			if s := state(t, st); s != store.StateAwaitingRescan {
				t.Fatalf("stored limited result verified the proposal: %s", s)
			}
			// A later scan without the limit decides.
			limit(eng, false)
			eng.db.UpdatedAt = eng.db.UpdatedAt.Add(time.Minute)
			sc.Once(ctx)
			if s := state(t, st); s != store.StateVerifiedFixed {
				t.Fatalf("want verified_fixed after a clean scan, got %s", s)
			}
		})
	}
}
