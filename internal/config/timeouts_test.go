package config

import (
	"testing"
	"time"
)

func TestLoadTimeouts(t *testing.T) {
	c, err := Load(write(t, `kill_switch_path = "/k"`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Timeouts.StatusSnapshotBuildOrDefault() != 2*time.Minute || c.Timeouts.DBJobOrDefault() != 5*time.Minute {
		t.Fatalf("defaults: %+v", c.Timeouts)
	}
	c, err = Load(write(t, "kill_switch_path = \"/k\"\n[timeouts]\nstatus_snapshot_build = \"10m\"\ndb_job = \"1h\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Timeouts.StatusSnapshotBuildOrDefault() != 10*time.Minute || c.Timeouts.DBJobOrDefault() != time.Hour {
		t.Fatalf("set: %+v", c.Timeouts)
	}
	for _, in := range []string{`status_snapshot_build = "-1s"`, `db_job = "-1m"`, `db_job = "25h"`} {
		if _, err := Load(write(t, "kill_switch_path = \"/k\"\n[timeouts]\n"+in+"\n")); err == nil {
			t.Fatalf("accepted %q", in)
		}
	}
}
