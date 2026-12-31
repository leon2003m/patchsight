package store

import (
	"testing"
	"time"

	"patchsight/internal/agentbundle"
)

// The built-in OS item works without the agent scripts: its fresh clock must not make a host "outdated".
func TestRolloutStateOSItemOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Hour).Format(time.RFC3339Nano)
	for _, c := range []struct {
		name, bundle, pkgs, clocks, want string
		noItems                          bool
	}{
		{name: "OS item only", clocks: "system.sw.os.get=" + fresh, want: RolloutScriptsMissing},
		{name: "nothing delivered", want: RolloutScriptsMissing},
		{name: "OS item and a script item", clocks: "system.sw.os.get=" + fresh + ",patchsight.reboot.required=" + fresh, want: RolloutScriptsOutdated},
		{name: "current bundle", bundle: agentbundle.Expected, pkgs: fresh, want: RolloutOK},
		{name: "no items", noItems: true, want: RolloutTemplateMissing},
	} {
		if got := rolloutState(c.noItems, c.bundle, "", c.pkgs, c.clocks, time.Time{}, now); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
