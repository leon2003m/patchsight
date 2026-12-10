package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/agentbundle"
	"patchsight/internal/store"
)

// A host without the bundle item, or with another fingerprint, is shown as "agent scripts outdated"
// on its page and in the host list. A host with the fingerprint of this server is not.
func TestAgentScriptsOutdatedShown(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	snap := []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", PackagesAt: time.Now(), AgentBundle: agentbundle.Expected},
		{Name: "web2", ZabbixID: "2", PackagesAt: time.Now()},
		{Name: "web3", ZabbixID: "3", PackagesAt: time.Now(), AgentBundle: agentbundle.Prefix + strings.Repeat("0", 64)},
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	if n := strings.Count(list, ">agent scripts outdated<"); n != 2 {
		t.Errorf("host list shows the badge %d times, want 2 (web2, web3)", n)
	}
	for host, want := range map[string]bool{"web1": false, "web2": true, "web3": true} {
		body := do(e, "GET", "/hosts/"+host, viewer, nil).Body.String()
		if got := strings.Contains(body, "Agent scripts outdated."); got != want {
			t.Errorf("%s: note shown=%v, want %v", host, got, want)
		}
	}
}
