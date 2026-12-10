package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// A Zabbix host without PatchSight items is in the collapsed section at the bottom, not in the
// host table; the section says what it means.
func TestHostsPageListsUninventoriedApart(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	if err := e.st.ReplaceUninventoried(context.Background(), []store.UninvHost{{Name: "lm-web-checks", ZabbixID: "77", TenantID: ""}}); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/hosts", viewer, nil).Body.String()
	i := strings.Index(b, "<details class=\"uninv\">")
	if i < 0 {
		t.Fatal("no collapsed section")
	}
	for _, want := range []string{"Zabbix hosts without PatchSight items (1)", "template is not linked", "web checks"} {
		if !strings.Contains(b[i:], want) {
			t.Errorf("section misses %q", want)
		}
	}
	if strings.Contains(b[:i], "lm-web-checks") {
		t.Error("the host is in the main table or the KPIs")
	}
	if strings.Contains(b, `href="/hosts/lm-web-checks"`) {
		t.Error("a host page link exists for a host without inventory")
	}
	// Nothing to list: no section at all.
	if err := e.st.ReplaceUninventoried(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(do(e, "GET", "/hosts", viewer, nil).Body.String(), "without PatchSight items") {
		t.Error("empty section shown")
	}
}

// The list follows the host scope: a tenant sees its own hosts only, never other tenants' or
// hosts without a tenant; the global scope sees all.
func TestLeakUninventoriedFollowsScope(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	err := e.st.ReplaceUninventoried(context.Background(), []store.UninvHost{
		{Name: "a-checks", ZabbixID: "101", TenantID: "a"},
		{Name: "b-checks", ZabbixID: "102", TenantID: "b"},
		{Name: "none-checks", ZabbixID: "103"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, h := range map[string]http.Header{"a-viewer": uAViewer, "a-admin": uAAdmin} {
		b := do(e.env, "GET", "/hosts", h, nil).Body.String()
		if !strings.Contains(b, "a-checks") || strings.Contains(b, "b-checks") || strings.Contains(b, "none-checks") ||
			!strings.Contains(b, "without PatchSight items (1)") {
			t.Errorf("%s: wrong scope in the uninventoried list", name)
		}
	}
	for name, h := range map[string]http.Header{"g-viewer": uGViewer, "g-admin": uGAdmin} {
		b := do(e.env, "GET", "/hosts", h, nil).Body.String()
		for _, want := range []string{"a-checks", "b-checks", "none-checks", "(3)"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s misses %q", name, want)
			}
		}
	}
}

// With the assets file on, a Zabbix host without PatchSight items that no asset names is shown
// as not covered, with the hint to add it; one that an asset names links to the asset.
func TestUninventoriedHostNotInAssetsFileIsNotCovered(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	e.srv.assets = true
	e.srv.assetHosts = map[string]string{"sw-known": "asset-sw"}
	if err := e.st.ReplaceUninventoried(context.Background(), []store.UninvHost{
		{Name: "sw-known", ZabbixID: "11"}, {Name: "sw-lost", ZabbixID: "12"}}); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/hosts", viewer, nil).Body.String()
	i := strings.Index(b, "<details class=\"uninv\">")
	if i < 0 {
		t.Fatal("no section")
	}
	b = b[i:]
	if !strings.Contains(b, `href="/assets/asset-sw"`) {
		t.Error("covered host does not link to its asset")
	}
	if strings.Count(b, "not covered") != 1 || !strings.Contains(b, "not in the assets file") {
		t.Errorf("host outside the assets file must show exactly one not-covered hint: %s", b)
	}
}
