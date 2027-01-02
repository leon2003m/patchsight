package web

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

// The inventory banner appears on every page while the refresh fails or is too
// old and shows fixed text only.
func TestRefreshBanner(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	const generic = "Inventory refresh is failing or too old"
	const zero = "Zabbix returned no hosts"
	get := func() string { return do(e, "GET", "/hosts", viewer, nil).Body.String() }

	if body := get(); strings.Contains(body, generic) || strings.Contains(body, zero) {
		t.Error("banner without any refresh problem")
	}
	if err := e.st.RecordRefresh(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(get(), generic) {
		t.Error("banner after a good refresh")
	}
	if err := e.st.RecordRefresh(ctx, store.ReasonZabbix); err != nil {
		t.Fatal(err)
	}
	if body := get(); !strings.Contains(body, generic) || strings.Contains(body, zero) {
		t.Error("no generic banner for a failed refresh")
	}
	if err := e.st.RecordRefresh(ctx, store.ReasonZeroHosts); err != nil {
		t.Fatal(err)
	}
	if body := get(); !strings.Contains(body, zero) || strings.Contains(body, generic) {
		t.Error("no zero-host banner")
	}
	// Recovered, but the last success is too old.
	if err := e.st.RecordRefresh(ctx, ""); err != nil {
		t.Fatal(err)
	}
	e.srv.refreshMax = time.Nanosecond
	time.Sleep(2 * time.Millisecond)
	if !strings.Contains(get(), generic) {
		t.Error("no banner for an old refresh")
	}
	e.srv.refreshMax = time.Hour
	if strings.Contains(get(), generic) {
		t.Error("banner for a fresh refresh")
	}
}

// Skipped hosts (invalid Zabbix name) get a warning with the Zabbix ids, never the name.
func TestSkippedHostsBanner(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	get := func() string { return do(e, "GET", "/hosts", viewer, nil).Body.String() }
	if strings.Contains(get(), "are NOT scanned") {
		t.Fatal("banner without skipped hosts")
	}
	if err := e.st.RecordSkippedHosts(ctx, []string{"10084", "<script>"}); err != nil {
		t.Fatal(err)
	}
	body := get()
	if !strings.Contains(body, "2 host(s) in Zabbix could not be taken and are NOT scanned") || !strings.Contains(body, "<code>10084</code>") ||
		strings.Contains(body, "Rename") || strings.Contains(body, "<script>") {
		t.Errorf("banner: %s", body)
	}
	if err := e.st.RecordSkippedHosts(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(get(), "are NOT scanned") {
		t.Error("banner after the hosts were renamed")
	}
}

// A host named from its Zabbix name shows that name, escaped.
func TestHostPageShowsZabbixName(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1"},
		{Name: "script-x-script-", ZabbixID: "2", ZabbixName: "<script>x</script>"},
	}); err != nil {
		t.Fatal(err)
	}
	body := do(e, "GET", "/hosts/script-x-script-", viewer, nil).Body.String()
	if !strings.Contains(body, `<span class="k">Zabbix name</span><code>&lt;script&gt;x&lt;/script&gt;</code>`) || strings.Contains(body, "<script>x") {
		t.Errorf("zabbix name: %s", body)
	}
	if b := do(e, "GET", "/hosts/web1", viewer, nil).Body.String(); strings.Contains(b, `<span class="k">Zabbix name</span>`) {
		t.Error("Zabbix name shown for an unchanged name")
	}
}

// Hosts that match no tenant or several get a banner with the counts; none, no banner.
func TestTenantBanners(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	get := func() string { return do(e, "GET", "/hosts", viewer, nil).Body.String() }
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "a", ZabbixID: "1", TenantID: "default"}}); err != nil {
		t.Fatal(err)
	}
	if b := get(); strings.Contains(b, "match no tenant") || strings.Contains(b, "more than one tenant") {
		t.Error("banner without unassigned or ambiguous hosts")
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "a", ZabbixID: "1", TenantID: "t"}, {Name: "b", ZabbixID: "2"}, {Name: "c", ZabbixID: "3"},
		{Name: "d", ZabbixID: "4", Ambiguous: true},
	}); err != nil {
		t.Fatal(err)
	}
	b := get()
	if !strings.Contains(b, "<strong>2 host(s) match no tenant</strong>") || !strings.Contains(b, "<strong>1 host(s) match more than one tenant</strong>") {
		t.Errorf("banners: %s", b)
	}
}
