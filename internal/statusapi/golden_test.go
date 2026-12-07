package statusapi

import (
	"context"
	"os"
	"testing"
	"time"

	"patchsight/internal/store"
)

// TestGlobalStatusGolden pins the exact bytes of /api/v1/status (recorded
// before the per-tenant endpoint was added). Regenerate with UPDATE_GOLDEN=1
// only for a deliberate schema change.
func TestGlobalStatusGolden(t *testing.T) {
	reboot := true
	upg := 5
	ts := time.Date(2026, 11, 8, 9, 0, 0, 0, time.UTC)
	src := fakeSrc{hs: []store.HostStatus{
		{Name: "web1", ZabbixName: "Web One", ScanState: store.ScanOK, LastScanOK: ts, Findings: &store.Severities{Critical: 1, High: 2},
			OpenProposals: 2, AwaitingApproval: 1, VerifiedFixed7d: 3, RebootRequired: &reboot, CoverageState: store.StateOK, Upgradable: &upg},
		{Name: "db1", ScanState: store.ScanNever, CoverageState: store.StateUnknown,
			Coverage: store.Coverage{TruncatedItems: []string{"k"}, ScanLimits: []string{store.LimitOSEOL}}},
	}}
	h := Handler(src, Health{Refresh: func(_ context.Context) (store.RefreshState, error) {
		return store.RefreshState{LastOK: ts, LastAttempt: ts, SkippedCount: 1, SkippedIDs: []string{"9"}, UnassignedCount: 2, AmbiguousCount: 1, UninventoriedCount: 3}, nil
	}, MaxAge: time.Hour}, fixed)
	got := do(h, "GET", "/api/v1/status").Body.Bytes()
	const path = "testdata/status_global.golden.json"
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
		t.Errorf("global status changed:\n got %s\nwant %s", got, want)
	}
}
