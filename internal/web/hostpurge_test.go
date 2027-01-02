package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"patchsight/internal/store"
)

// purgeEnv is the leak env with history on, where alpha-db and orphan-x left
// the Zabbix inventory.
func purgeEnv(t *testing.T) *leakEnv {
	t.Helper()
	e := newLeakEnv(t)
	ctx := context.Background()
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	snap := func(skip ...string) {
		var hs []store.HostSnapshot
		for i, h := range leakHosts {
			if slices.Contains(skip, h.name) {
				continue
			}
			hs = append(hs, store.HostSnapshot{Name: h.name, ZabbixID: strconv.Itoa(i + 1), TenantID: h.tenant, Ambiguous: h.ambiguous, IPs: []string{h.ip}})
		}
		if err := e.st.ReplaceSnapshot(ctx, hs); err != nil {
			t.Fatal(err)
		}
	}
	snap()
	snap("alpha-db", "orphan-x")
	return e
}

func purgeForm(name string) url.Values { return url.Values{"confirm_name": {name}} }

func histHostExists(t *testing.T, e *leakEnv, name string) bool {
	t.Helper()
	_, err := e.st.HistoryHostInfo(context.Background(), store.AllScope, name)
	return err == nil
}

func TestPurgeHostAccessRules(t *testing.T) {
	t.Parallel()
	purge := func(host string) string { return "/hosts/" + host + "/purge" }
	e := purgeEnv(t)
	// viewers are 403 at the route
	for name, h := range map[string]http.Header{"tenant viewer": uAViewer, "global viewer": uGViewer} {
		if w := e.postForm(t, h, purge("alpha-db"), purgeForm("alpha-db")); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, w.Code)
		}
	}
	// an admin of another tenant sees nothing: 404
	if w := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), purge("alpha-db"), purgeForm("alpha-db")); w.Code != http.StatusNotFound {
		t.Errorf("out of scope: %d, want 404", w.Code)
	}
	// a viewer of the host's tenant who is admin elsewhere: 403
	if w := e.postForm(t, hdr("mixed@x", "pw-a-viewer,pw-b-admin"), purge("alpha-db"), purgeForm("alpha-db")); w.Code != http.StatusForbidden {
		t.Errorf("not admin for the tenant: %d, want 403", w.Code)
	}
	// a tenant admin cannot reach an unassigned host
	if w := e.postForm(t, uAAdmin, purge("orphan-x"), purgeForm("orphan-x")); w.Code != http.StatusNotFound {
		t.Errorf("unassigned host: %d, want 404", w.Code)
	}
	// a host still in the inventory is refused
	if w := e.postForm(t, uAAdmin, purge("alpha-web"), purgeForm("alpha-web")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "still in the Zabbix inventory") {
		t.Errorf("present host: %d %s", w.Code, w.Body)
	}
	// the typed name must match
	for _, typed := range []string{"", "alpha", "ALPHA-DB", "alpha-db "} {
		if w := e.postForm(t, uAAdmin, purge("alpha-db"), purgeForm(typed)); w.Code != http.StatusBadRequest {
			t.Errorf("confirm %q: %d, want 400", typed, w.Code)
		}
	}
	// a bad CSRF token is refused
	c, _ := e.session(t, uAAdmin)
	f := purgeForm("alpha-db")
	f.Set("csrf_token", "wrong")
	if w := do(e.env, "POST", purge("alpha-db"), withOrigin(uAAdmin), f, c); w.Code != http.StatusForbidden {
		t.Errorf("bad csrf: %d", w.Code)
	}
	if !histHostExists(t, e, "alpha-db") || !histHostExists(t, e, "orphan-x") || !histHostExists(t, e, "alpha-web") {
		t.Fatal("a refused purge deleted the host")
	}
	es, err := e.st.AuditList(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range es {
		if a.Action == "host_purged" {
			t.Fatalf("a refused purge wrote an audit entry: %+v", a)
		}
	}
}

func TestPurgeHostSuccess(t *testing.T) {
	t.Parallel()
	e := purgeEnv(t)
	ctx := context.Background()
	// the history page of the gone host offers the purge to its admin only
	if code, body := e.get(t, uAAdmin, "/hosts/alpha-db/history"); code != http.StatusOK || !strings.Contains(body, `action="/hosts/alpha-db/purge"`) {
		t.Fatalf("admin page: %d, form shown %v", code, strings.Contains(body, "/purge"))
	}
	if code, body := e.get(t, uAViewer, "/hosts/alpha-db/history"); code != http.StatusOK || strings.Contains(body, "/purge") {
		t.Fatalf("viewer page: %d, form shown %v", code, strings.Contains(body, "/purge"))
	}
	if code, body := e.get(t, uAAdmin, "/hosts/alpha-web/history"); code != http.StatusOK || strings.Contains(body, "/purge") {
		t.Fatalf("present host page: %d, form shown %v", code, strings.Contains(body, "/purge"))
	}
	old, err := e.st.HostPurgeTarget(ctx, store.AllScope, "alpha-db")
	if err != nil {
		t.Fatal(err)
	}
	// a form without the history it was opened for, or for another one, deletes nothing
	stale := purgeForm("alpha-db")
	stale.Set("history_id", strconv.FormatInt(old.ID+100, 10))
	stale.Set("zabbix_id", old.ZabbixID)
	for _, f := range []url.Values{purgeForm("alpha-db"), stale} {
		if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/purge", f); w.Code != http.StatusConflict || !histHostExists(t, e, "alpha-db") {
			t.Fatalf("stale form: %d %s", w.Code, w.Body)
		}
	}
	form := purgeForm("alpha-db")
	form.Set("history_id", strconv.FormatInt(old.ID, 10))
	form.Set("zabbix_id", old.ZabbixID)
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/purge", form); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/hosts?done=host-purged" {
		t.Fatalf("purge: %d %s %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if code, body := e.get(t, uAAdmin, "/hosts?done=host-purged"); code != http.StatusOK || !strings.Contains(body, `<div class="note ok" role="status">The host and all its data were purged.</div>`) {
		t.Errorf("no notice after the purge: %d", code)
	}
	if _, body := e.get(t, uAAdmin, "/hosts?done=%3Cb%3Ex%3C/b%3E"); strings.Contains(body, `role="status">`) && strings.Contains(body, "<b>x</b>") {
		t.Error("an unknown done key is echoed")
	}
	if histHostExists(t, e, "alpha-db") {
		t.Fatal("history row kept")
	}
	if !histHostExists(t, e, "alpha-web") {
		t.Fatal("another host's history deleted")
	}
	if code, _ := e.get(t, uAAdmin, "/hosts/alpha-db/history"); code != http.StatusNotFound {
		t.Errorf("history page after the purge: %d", code)
	}
	es, err := e.st.AuditList(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, a := range es {
		if a.Action == "host_purged" {
			found = true
			if a.Target != "alpha-db" || a.Actor != "a-admin@x" || !strings.Contains(a.Params, "zabbix_id=2") || !strings.Contains(a.Params, "purged_tenant=a") || !strings.Contains(a.Params, "hist_hosts=1") {
				t.Errorf("audit entry: %+v", a)
			}
		}
	}
	if !found {
		t.Fatal("no host_purged audit entry")
	}
	if err := e.st.Verify(ctx); err != nil {
		t.Errorf("audit chain: %v", err)
	}
	// a second purge finds nothing
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/purge", purgeForm("alpha-db")); w.Code != http.StatusNotFound {
		t.Errorf("second purge: %d", w.Code)
	}
}
