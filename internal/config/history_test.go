package config

import "testing"

func TestLoadHistoryChurnLimits(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.History.MaxPkgChangesPerHostDayOrDefault() != DefaultHistoryMaxPkgChanges || c.History.MaxStateEventsPerHostDayOrDefault() != DefaultHistoryMaxStateEvents {
		t.Fatalf("defaults: %+v", c.History)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[history]\nenabled = true\nmax_pkg_changes_per_host_day = 20000\nmax_state_events_per_host_day = 10\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.History.MaxPkgChangesPerHostDayOrDefault() != 20000 || c.History.MaxStateEventsPerHostDayOrDefault() != 10 {
		t.Fatalf("set: %+v", c.History)
	}
	for _, in := range []string{"max_pkg_changes_per_host_day = -1", "max_state_events_per_host_day = -1", "max_pkg_changes_per_host_day = 10000001"} {
		if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[history]\n"+in+"\n")); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}
