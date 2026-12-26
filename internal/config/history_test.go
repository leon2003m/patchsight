package config

import (
	"testing"
	"time"
)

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

func TestHistoryDefaultsAndValidate(t *testing.T) {
	var h History
	if h.RetainFindingsOrDefault() != DefaultHistoryRetainFindings || h.GoneGraceOrDefault() != DefaultHistoryGoneGrace ||
		h.RetainDailyHostCountsOrDefault() != DefaultHistoryRetainDailyHostCount || h.PruneBatchOrDefault() != DefaultHistoryPruneBatch {
		t.Fatalf("zero values must give the defaults: %+v", h)
	}
	h.RetainFindings.Duration = time.Hour
	h.GoneGrace.Duration = time.Minute
	h.RetainDailyHostCounts.Duration = time.Second
	h.PruneBatch = 7
	if h.RetainFindingsOrDefault() != time.Hour || h.GoneGraceOrDefault() != time.Minute ||
		h.RetainDailyHostCountsOrDefault() != time.Second || h.PruneBatchOrDefault() != 7 {
		t.Errorf("set values must win: %+v", h)
	}
	bad := []History{
		{RetainFindings: Duration{-time.Hour}}, {GoneGrace: Duration{-1}}, {RetainDailyHostCounts: Duration{-1}},
		{PruneBatch: -1}, {PruneBatch: 1_000_001},
		{MaxPkgChangesPerHostDay: -1}, {MaxPkgChangesPerHostDay: 10_000_001},
		{MaxStateEventsPerHostDay: -1}, {MaxStateEventsPerHostDay: 100_001},
	}
	for i, b := range bad {
		if err := b.validate(); err == nil {
			t.Errorf("case %d must be rejected: %+v", i, b)
		}
	}
	for _, g := range []History{{}, {PruneBatch: 1_000_000, MaxPkgChangesPerHostDay: 10_000_000, MaxStateEventsPerHostDay: 100_000}} {
		if err := g.validate(); err != nil {
			t.Errorf("%+v: %v", g, err)
		}
	}
}
