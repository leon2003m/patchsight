package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"patchsight/internal/agentbundle"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

func rolloutCollector(t *testing.T, src *fakeSrc) (*store.Store, *Collector) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// Each of the four rollout states: ok, scripts-outdated, scripts-missing (template items exist but no script item
// delivers; the built-in OS item alone does not count as a script) and template-missing (no patchsight.* item at all:
// the host is listed apart, so the inventory does not hold it).
func TestRolloutStates(t *testing.T) {
	dpkg := "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
	src := &fakeSrc{values: map[string]string{}, noItems: map[string]bool{"5": true}}
	for i, n := range []string{"ok", "outdated", "noscripts", "osonly", "notemplate"} {
		id := string(rune('1' + i))
		src.hosts = append(src.hosts, zabbix.Host{ID: id, Name: n, Groups: []string{"Linux"}})
	}
	src.values["1-"+KeyDpkg], src.values["1-"+KeyBundle] = dpkg, agentbundle.Expected
	src.values["2-"+KeyDpkg] = dpkg // fresh data, no bundle
	// noscripts: items defined, no value. osonly: only the OS item has a value.
	src.values["4-"+KeyOS] = `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`
	st, c := rolloutCollector(t, src)
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, err := st.ListHosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"ok": store.RolloutOK, "outdated": store.RolloutScriptsOutdated, "noscripts": store.RolloutScriptsMissing, "osonly": store.RolloutScriptsMissing}
	if len(hs) != len(want) {
		t.Fatalf("inventory has %d hosts, want %d", len(hs), len(want))
	}
	for _, h := range hs {
		if h.Rollout != want[h.Name] {
			t.Errorf("%s: rollout %q, want %q", h.Name, h.Rollout, want[h.Name])
		}
		if h.AgentOutdated != (h.Rollout == store.RolloutScriptsOutdated) {
			t.Errorf("%s: AgentOutdated %v does not follow the state", h.Name, h.AgentOutdated)
		}
	}
	u, err := st.ListUninventoriedScoped(context.Background(), store.AllScope)
	if err != nil || len(u) != 1 || u[0].Name != "notemplate" {
		t.Fatalf("uninventoried = %v, %v; want notemplate", u, err)
	}
	cnt, err := st.RolloutCountsAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cnt.TemplateMissing != 0 || cnt.ScriptsMissing != 2 || cnt.ScriptsOutdated != 1 {
		t.Errorf("counts = %+v", cnt)
	}
}

// No host has any PatchSight item: the hosts stay in the inventory and are all template-missing.
func TestRolloutNoItemsAnywhere(t *testing.T) {
	src := &fakeSrc{values: map[string]string{}, noItems: map[string]bool{"1": true, "2": true}}
	for _, id := range []string{"1", "2"} {
		src.hosts = append(src.hosts, zabbix.Host{ID: id, Name: "h" + id, Groups: []string{"Linux"}})
	}
	st, c := rolloutCollector(t, src)
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, _ := st.ListHosts(context.Background())
	if len(hs) != 2 {
		t.Fatalf("hosts = %d", len(hs))
	}
	for _, h := range hs {
		if h.Rollout != store.RolloutTemplateMissing {
			t.Errorf("%s: rollout %q", h.Name, h.Rollout)
		}
	}
}
