package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/agentbundle"
	"patchsight/internal/store"
)

// The host list names each rollout state with its fix, shows counts above the table that link to a server-side
// filter, and the filter keeps only the hosts of that state. Hosts without any item are listed apart.
func TestRolloutStatesInHostList(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	now := time.Now()
	snap := []store.HostSnapshot{
		{Name: "okhost", ZabbixID: "1", PackagesAt: now, AgentBundle: agentbundle.Expected},
		{Name: "oldhost", ZabbixID: "2", PackagesAt: now},
		{Name: "nohost", ZabbixID: "3"},
		{Name: "tplhost", ZabbixID: "4", NoAgentItems: true},
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceUninventoried(context.Background(), []store.UninvHost{{Name: "web-check", ZabbixID: "9"}}); err != nil {
		t.Fatal(err)
	}
	list := do(e, "GET", "/hosts", viewer, nil).Body.String()
	for _, want := range []string{
		`/hosts?rollout=template-missing"`, "/hosts?rollout=template-missing#uninventoried", ">1 Zabbix host without PatchSight items<", ">1 template not linked<",
		"/hosts?rollout=scripts-missing", ">1 agent scripts missing<",
		"/hosts?rollout=scripts-outdated", ">1 agent scripts outdated<",
		">agent scripts missing</a>: items exist, no value yet",
	} {
		if !strings.Contains(list, want) {
			t.Errorf("host list lacks %q", want)
		}
	}
	for state, hosts := range map[string][]string{
		"template-missing": {"tplhost"}, "scripts-missing": {"nohost"}, "scripts-outdated": {"oldhost"},
	} {
		body := do(e, "GET", "/hosts?rollout="+state, viewer, nil).Body.String()
		for _, h := range []string{"okhost", "oldhost", "nohost", "tplhost"} {
			in := strings.Contains(body, `<a href="/hosts/`+h+`">`)
			if want := len(hosts) == 1 && hosts[0] == h; in != want {
				t.Errorf("filter %s: host %s listed=%v, want %v", state, h, in, want)
			}
		}
		if !strings.Contains(body, `Showing only "`+state+`"`) {
			t.Errorf("filter %s: no filter note", state)
		}
	}
	if body := do(e, "GET", "/hosts/tplhost", viewer, nil).Body.String(); !strings.Contains(body, "PatchSight template not linked.") || !strings.Contains(body, "setup-zabbix") {
		t.Error("host page of a template-missing host lacks the note and the fix")
	}
	if body := do(e, "GET", "/hosts/nohost", viewer, nil).Body.String(); !strings.Contains(body, "Agent scripts missing.") || !strings.Contains(body, "agent-install.yml") {
		t.Error("host page of a scripts-missing host lacks the note and the fix")
	}
	if body := do(e, "GET", "/hosts/okhost", viewer, nil).Body.String(); strings.Contains(body, "id=\"agent-scripts\"") {
		t.Error("ok host shows a rollout note")
	}
}
