package proprank

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

// remote_unauth_targets counts only targets in the worst tier, so the reason
// text "N targets, M of them remote without auth" is consistent.
func TestRemoteUnauthCountsOnlyTheWorstTier(t *testing.T) {
	p := prop(1, "2026-11-10T00:00:00Z",
		remote(nowT("CVE-1", "curl", "HIGH")), nowT("CVE-2", "curl", "HIGH"),
		remote(soonT("CVE-3", "curl", "HIGH")), remote(soonT("CVE-4", "curl", "HIGH")), remote(planT("CVE-5", "curl", "LOW")))
	k := KeysOf(p, Signals{})
	if k.WorstTier != "now" || k.TierTargets != 2 || k.RemoteUnauthTargets != 1 {
		t.Fatalf("keys %+v", k)
	}
	if r := Sort([]store.Proposal{p}, Signals{})[0].Reason(); !strings.Contains(r, "tier now (2 targets, 1 of them remote without auth)") {
		t.Errorf("reason: %s", r)
	}
	// the key compares the in-tier count: 3 remote targets in a lower tier must not win
	a := prop(2, "2026-11-10T00:00:00Z", remote(nowT("CVE-1", "curl", "LOW")), nowT("CVE-2", "curl", "LOW"),
		remote(soonT("CVE-3", "curl", "LOW")), remote(soonT("CVE-4", "curl", "LOW")), remote(soonT("CVE-5", "curl", "LOW")))
	b := prop(3, "2026-11-01T00:00:00Z", remote(nowT("CVE-6", "curl", "LOW")), remote(nowT("CVE-7", "curl", "LOW")))
	// equal tier-now exposure and bucket; b has 2 targets and 2 remote, a has 2 targets and 1 remote
	if got := ids(Sort([]store.Proposal{a, b}, Signals{})); got[0] != 3 {
		t.Errorf("order %v: b has more remote-unauth targets in the tier", got)
	}
	if k := KeysOf(a, Signals{}); k.RemoteUnauthTargets != 1 {
		t.Errorf("a: %+v", k)
	}
}
