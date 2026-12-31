package main

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The hosts check names each rollout state with its count and fix, and is not OK while one exists.
func TestHostsCheckRolloutStates(t *testing.T) {
	f := store.DoctorFacts{Hosts: 2, HostsWithInventory: 2, NewestInventory: docNow}
	if d := hostsCheck(2, true, f, nil, docNow); d.Status != docOK {
		t.Fatalf("clean install: %s", d.Status)
	}
	for state, want := range map[string]string{
		store.RolloutTemplateMissing: "setup-zabbix",
		store.RolloutScriptsMissing:  "agent-install.yml",
		store.RolloutScriptsOutdated: "install.sh",
	} {
		f.Rollout = store.RolloutCounts{}
		switch state {
		case store.RolloutTemplateMissing:
			f.Rollout.TemplateMissing = 3
		case store.RolloutScriptsMissing:
			f.Rollout.ScriptsMissing = 3
		default:
			f.Rollout.ScriptsOutdated = 3
		}
		d := hostsCheck(2, true, f, nil, docNow)
		if d.Status != docWarn || !strings.Contains(d.Fact, "3 "+store.RolloutLabel(state)) || !strings.Contains(d.Next, want) {
			t.Errorf("%s: %s / %q / %q", state, d.Status, d.Fact, d.Next)
		}
	}
}

// Old or failed data is never OK.
func TestDoctorWarnsOnOldData(t *testing.T) {
	old := docNow.Add(-store.MaxItemAge - time.Hour)
	if d := hostsBase(2, true, store.DoctorFacts{Hosts: 2, HostsWithInventory: 2, NewestInventory: old}, nil, docNow); d.Status != docWarn {
		t.Errorf("old inventory: %+v", d)
	}
	if d := hostsBase(2, true, store.DoctorFacts{Hosts: 2, HostsWithInventory: 2, NewestInventory: docNow, HostsOffline: 1}, nil, docNow); d.Status != docWarn || !strings.Contains(d.Fact, "1 hosts offline") {
		t.Errorf("offline: %+v", d)
	}
	for _, f := range []store.DoctorFacts{{LastScan: old}, {LastScan: docNow, HostsScanFailed: 1}, {LastScan: docNow, HostsNeverScanned: 1}} {
		if d := scanCheck(f, docNow); d.Status != docWarn {
			t.Errorf("%+v: %+v", f, d)
		}
	}
	if d := scanCheck(store.DoctorFacts{LastScan: docNow}, docNow); d.Status != docOK {
		t.Errorf("current: %+v", d)
	}
}
