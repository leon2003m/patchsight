package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"

	"patchsight/internal/store"
	"patchsight/internal/zabbix"
)

// A history read error of one item of one host must not stop the refresh of the other hosts.
// That host is not covered (never clean); a transport failure still stops the whole refresh.
func TestItemReadErrorMarksOnlyThatHost(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	vals := func(h string) map[string]string {
		return map[string]string{
			h + "-" + KeyDpkg:       "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n",
			h + "-" + KeyUpgradable: "#pw-v1 apt-upgradable\n",
			h + "-" + KeyOS:         `{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"}`,
		}
	}
	values := vals("1")
	for k, v := range vals("2") {
		values[k] = v
	}
	src := &fakeSrc{
		hosts: []zabbix.Host{
			{ID: "1", Name: "web1", Groups: []string{"Linux"}},
			{ID: "2", Name: "web2", Groups: []string{"Linux"}},
		},
		values:  values,
		readErr: map[string]error{"2-" + KeyDpkg: errors.New("zabbix history.get: API error -32500: Application error")},
	}
	c := &Collector{Src: src, Store: st, HostGroups: []string{"Linux"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := c.Once(ctx); err != nil {
		t.Fatalf("one item read error stopped the refresh: %v", err)
	}
	hs, _ := st.ListHosts(ctx)
	if len(hs) != 2 {
		t.Fatalf("hosts: %+v", hs)
	}
	if hs[0].Name != "web1" || hs[0].Packages != 1 || len(hs[0].StaleItems) != 0 {
		t.Errorf("healthy host: packages=%d stale=%v", hs[0].Packages, hs[0].StaleItems)
	}
	if hs[1].Name != "web2" || !slices.Contains(hs[1].StaleItems, KeyDpkg) || hs[1].Packages != 0 {
		t.Errorf("host with the read error must be stale, not clean: packages=%d stale=%v", hs[1].Packages, hs[1].StaleItems)
	}

	// A transport failure concerns every host: the refresh fails and the snapshot stays.
	src.readErr = map[string]error{"1-" + KeyOS: fmt.Errorf("zabbix history.get: %w: connection refused", zabbix.ErrTransport)}
	if err := c.Once(ctx); err == nil {
		t.Error("transport failure did not stop the refresh")
	}
	// Every history read refused (token rights): the refresh fails too.
	src.readErr = nil
	src.readErrAll = errors.New("zabbix history.get: API error -32602: No permissions")
	if err := c.Once(ctx); err == nil {
		t.Error("refresh with no readable value at all did not fail")
	}
	if hs, _ := st.ListHosts(ctx); len(hs) != 2 || hs[0].Packages != 1 {
		t.Errorf("snapshot lost: %+v", hs)
	}
}
