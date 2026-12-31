package mcpapi

import (
	"context"
	"testing"

	"patchsight/internal/store"
)

func TestParkedHostHasNoFixActions(t *testing.T) {
	f := fxFixture(t)
	args := map[string]any{"bucket": allBuckets, "limit": 200}
	before := f.fix(t, uAll, args)
	if len(before.Actions) == 0 || before.ParkedHosts != 0 {
		t.Fatalf("before: %d actions, %d parked", len(before.Actions), before.ParkedHosts)
	}
	name := before.Actions[0].Host
	if err := f.st.ParkHost(context.Background(), store.AllScope, "admin", name, "off on purpose"); err != nil {
		t.Fatal(err)
	}
	after := f.fix(t, uAll, args)
	if after.ParkedHosts != 1 || after.Total >= before.Total {
		t.Errorf("after: total %d of %d, %d parked", after.Total, before.Total, after.ParkedHosts)
	}
	for _, a := range after.Actions {
		if a.Host == name {
			t.Errorf("row of the parked host: %+v", a)
		}
	}
	var hs ListHostsOut
	f.call(t, uAll, "list_hosts", map[string]any{}, &hs)
	if len(hs.Parked) != 1 || hs.Parked[0].Name != name {
		t.Errorf("parked = %+v", hs.Parked)
	}
	for _, h := range hs.Hosts {
		if h.Name == name {
			t.Error("parked host in the host list")
		}
	}
}
