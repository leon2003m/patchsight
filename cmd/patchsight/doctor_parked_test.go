package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/agentbundle"
	"patchsight/internal/store"
)

// A parked host that is offline, failed its scan and lacks the template raises no
// doctor warning: the doctor only says that it is parked. The facts come from a
// real store, so the filter of the store is tested too.
func TestDoctorParkedHost(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "d.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	st.SetClock(func() time.Time { return docNow })
	// IDs and names are those of the fake Zabbix of docCase.
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "host-a", ZabbixID: "1", PackagesAt: docNow, AgentBundle: agentbundle.Expected},
		{Name: "host-b", ZabbixID: "2", PackagesAt: docNow.Add(-30 * 24 * time.Hour), NoAgentItems: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScan(ctx, "host-a", "h", "db", nil); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanFailure(ctx, "host-b", "boom"); err != nil {
		t.Fatal(err)
	}
	run := func() map[string]docCheck {
		t.Helper()
		f, err := st.DoctorFacts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]docCheck{}
		for _, c := range doctorRun(ctx, docCase{facts: &f}.env(), "x.toml") {
			out[c.Name] = c
		}
		return out
	}

	before := run()
	for name, want := range map[string]string{"hosts": "offline", "scan": "scan failed"} {
		if c := before[name]; c.Status != docWarn || !strings.Contains(c.Fact, want) {
			t.Fatalf("before the park, %s: %+v", name, c)
		}
	}
	if c := before["hosts"]; !strings.Contains(c.Fact, "agent rollout gaps") {
		t.Fatalf("before the park, no rollout gap: %+v", c)
	}
	if _, ok := before["parked"]; ok {
		t.Fatalf("parked line without a parked host: %+v", before["parked"])
	}

	if err := st.ParkHost(ctx, store.AllScope, "admin", "host-b", "off on purpose"); err != nil {
		t.Fatal(err)
	}
	after := run()
	if c := after["parked"]; c.Status != docOK || c.Fact != "1 hosts parked" {
		t.Errorf("parked line: %+v", c)
	}
	for _, name := range []string{"hosts", "scan"} {
		c := after[name]
		if c.Status != docOK {
			t.Errorf("%s: %+v", name, c)
		}
		for _, bad := range []string{"offline", "scan failed", "never scanned", "rollout gaps"} {
			if strings.Contains(c.Fact, bad) {
				t.Errorf("%s names %q of a parked host: %s", name, bad, c.Fact)
			}
		}
	}
	if c := after["hosts"]; !strings.HasPrefix(c.Fact, "1 Zabbix hosts,") {
		t.Errorf("parked host counted: %s", c.Fact)
	}
}
