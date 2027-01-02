package inventory

import (
	"strings"
	"testing"
)

func TestParseRootHelperLine(t *testing.T) {
	for _, st := range []string{"ok 12", "stale 7200", "missing", "failed the result is not owned by root"} {
		r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n@root-helper " + st + "\n/opt/a\n")
		if err != nil || r.RootHelper != st || r.Rejected != 0 || len(r.Items) != 1 {
			t.Errorf("%q: %+v %v", st, r, err)
		}
	}
	// contradictory or impossible states are rejected and never "ok"
	for _, lines := range []string{"ok 7200", "failed x\n@root-helper ok 1", "ok 1\n@root-helper ok 1", "failed\n@root-helper ok 1", "ok 1\n@root-helper failed"} {
		r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n@root-helper " + lines + "\n")
		if err != nil || r.Rejected != 1 || !strings.HasPrefix(r.RootHelper, "failed ") {
			t.Errorf("%q: %+v %v", lines, r, err)
		}
	}
	if r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n@root-helper ok 3600\n"); err != nil || r.RootHelper != "ok 3600" || r.Rejected != 0 {
		t.Errorf("limit: %+v %v", r, err)
	}
	// no line: switched off
	if r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n"); err != nil || r.RootHelper != "" {
		t.Errorf("off: %+v %v", r, err)
	}
	// a bad line is rejected and the state is "failed", never "ok" and never "switched off"
	for _, bad := range []string{"ok", "fine 1", "ok -1", "failed", "failed <x>"} {
		r, err := ParseUnmanagedFiles("#pw-v1 unmanaged-files\n@root-helper " + bad + "\n")
		if err != nil || r.RootHelper != "failed unreadable state line" || r.Rejected != 1 {
			t.Errorf("%q: %+v %v", bad, r, err)
		}
	}
}
