package store

import (
	"testing"
	"time"

	"patchsight/internal/agentbundle"
)

// Agent drift needs a bundle that is not current AND fresh data from the host.
func TestAgentOutdatedRule(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	fresh, old := at(-time.Hour), at(-MaxItemAge-time.Hour)
	for _, c := range []struct {
		name, bundle, pkgs, clocks string
		want                       bool
	}{
		{"current and fresh", agentbundle.Expected, fresh, "", false},
		{"offline: all items old, no bundle", "", old, "patchsight.reboot=" + old, false},
		{"offline: nothing at all", "", "", "", false},
		{"fresh packages, no bundle item (old agent)", "", fresh, "", true},
		{"fresh packages, stale bundle value (stored as none)", "", fresh, "patchsight.agent.bundle=" + old, true},
		{"fresh packages, other fingerprint", agentbundle.Prefix + "x", fresh, "", true},
		{"old packages, fresh other item (rpm host), no bundle", "", old, "patchsight.rpm=" + fresh, true},
		{"old packages, current bundle", agentbundle.Expected, old, "", false},
	} {
		if got := agentOutdated(c.bundle, c.pkgs, c.clocks, now); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
