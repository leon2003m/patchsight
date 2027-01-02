package collector

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A helper that is switched on and not working makes the item incomplete, even with no unreadable path, and its
// state reaches the doctor facts with the time of the report. A working one marks nothing.
func TestRootHelperState(t *testing.T) {
	for _, tc := range []struct {
		state      string
		age        time.Duration // age of the Zabbix value
		incomplete bool
	}{
		{"ok 12", time.Minute, false},
		{"stale 7200", time.Minute, true},
		{"missing", time.Minute, true},
		{"failed time limit", time.Minute, true},
		{"ok 12", 48 * time.Hour, true}, // the value itself is stale
	} {
		e := newStaleEnv(t)
		key := "1-" + KeyUnmanagedFiles
		e.src.values[key] = "#pw-v1 unmanaged-files\n@root-helper " + tc.state + "\n"
		e.src.clocks[key] = e.now.Add(-tc.age)
		h, _ := e.run()
		got := slices.Contains(h.TruncatedItems, KeyUnmanagedFiles) || slices.Contains(h.StaleItems, KeyUnmanagedFiles)
		if got != tc.incomplete {
			t.Errorf("%q: incomplete = %v (truncated %v, stale %v)", tc.state, got, h.TruncatedItems, h.StaleItems)
		}
		f, err := e.st.DoctorFacts(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(f.RootHelpers) != 1 || f.RootHelpers[0].State != tc.state || !f.RootHelpers[0].At.Equal(e.now.Add(-tc.age)) {
			t.Errorf("%q: %+v", tc.state, f.RootHelpers)
		}
	}
}
