package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/agentbundle"
	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// A host that delivers fresh data is "agent scripts outdated" unless it reports a fresh, valid
// fingerprint that equals the bundle of this server. Missing, other, garbled, unsupported and old
// values all count as outdated (a fresh package list with an old bundle value is outdated too). A
// host with no fresh item at all (switched off) is not outdated: it is shown as stale elsewhere.
func TestOnceAgentBundle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dpkg := "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"
	other := agentbundle.Prefix + "0000000000000000000000000000000000000000000000000000000000000000"
	names := []string{"current", "other", "missing", "garbage", "unsup", "old", "offline", "waiting"}
	src := &fakeSrc{
		hosts:  []zabbix.Host{},
		values: map[string]string{},
	}
	vals := map[string]string{"current": agentbundle.Expected + "\n", "other": other, "garbage": "pw-bundle: cannot read x", "unsup": agentbundle.Expected, "old": agentbundle.Expected, "waiting": other}
	// "offline" is switched off: every item is old (no fresh item), it has no bundle value.
	for i, n := range names {
		id := string(rune('1' + i))
		src.hosts = append(src.hosts, zabbix.Host{ID: id, Name: n, Groups: []string{"Linux"}})
		src.values[id+"-"+KeyDpkg] = dpkg
		if v, ok := vals[n]; ok {
			src.values[id+"-"+KeyBundle] = v
		}
	}
	src.unsupported = map[string]bool{"5-" + KeyBundle: true}
	oldAt := time.Now().Add(-MaxItemAge - time.Hour)
	src.clocks = map[string]time.Time{"6-" + KeyBundle: oldAt, "7-" + KeyDpkg: oldAt,
		// reported before the store first saw the fingerprint of this server: awaited, not outdated
		"8-" + KeyBundle: time.Now().Add(-time.Hour)}
	c := &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	hs, err := st.ListHosts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if want := h.Name != "current" && h.Name != "offline" && h.Name != "waiting"; h.AgentOutdated != want {
			t.Errorf("%s: AgentOutdated=%v, want %v", h.Name, h.AgentOutdated, want)
		}
		if h.Name == "waiting" && h.Rollout != store.RolloutScriptsWaiting {
			t.Errorf("waiting: rollout %q", h.Rollout)
		}
		if h.Rejected != 0 {
			t.Errorf("%s: rejected=%d (the bundle item is not a package list)", h.Name, h.Rejected)
		}
	}
	status, err := st.HostStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, h := range status {
		if h.AgentOutdated {
			n++
		}
	}
	if n != len(names)-3 {
		t.Errorf("HostStatus outdated hosts = %d, want %d", n, len(names)-3)
	}
}
