package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/store"
)

func TestParkHostPages(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	park := func() url.Values { return url.Values{"reason": {"off on purpose"}} }
	if w := e.postForm(t, uAViewer, "/hosts/alpha-db/park", park()); w.Code != http.StatusForbidden {
		t.Errorf("viewer: %d, want 403", w.Code)
	}
	if w := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), "/hosts/alpha-db/park", park()); w.Code != http.StatusNotFound {
		t.Errorf("out of scope: %d, want 404", w.Code)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/park", url.Values{"reason": {" "}}); w.Code != http.StatusBadRequest {
		t.Errorf("no reason: %d, want 400", w.Code)
	}
	if _, body := e.get(t, uAAdmin, "/hosts/alpha-db/facts"); !strings.Contains(body, `action="/hosts/alpha-db/park"`) {
		t.Error("the host page has no park form")
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/park", park()); w.Code != http.StatusSeeOther {
		t.Fatalf("park: %d %s", w.Code, w.Body)
	}
	if code, body := e.get(t, uAAdmin, "/hosts/alpha-db"); code != http.StatusOK || !strings.Contains(body, "This host is parked.") ||
		!strings.Contains(body, "off on purpose") || !strings.Contains(body, `action="/hosts/alpha-db/unpark"`) {
		t.Errorf("parked page: %d %s", code, body)
	}
	if _, body := e.get(t, uAViewer, "/hosts/alpha-db"); strings.Contains(body, "/unpark") || strings.Contains(body, "/purge") {
		t.Error("a viewer sees an action of the parked page")
	}
	ps, err := e.st.ParkedHostsScoped(context.Background(), store.AllScope)
	if err != nil || len(ps) != 1 {
		t.Fatalf("parks: %+v %v", ps, err)
	}
	zid := ps[0].ZabbixID
	for _, path := range []string{"/hosts", "/hosts?state=parked"} {
		if _, body := e.get(t, uAAdmin, path); !strings.Contains(body, "Parked hosts (1)") {
			t.Errorf("%s: no parked list", path)
		}
	}
	if _, body := e.get(t, hdr("b-admin@x", "pw-b-admin"), "/hosts"); strings.Contains(body, "Parked hosts") {
		t.Error("another tenant sees the parked host")
	}
	if w := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), "/hosts/alpha-db/unpark", url.Values{"zabbix_id": {zid}}); w.Code != http.StatusNotFound {
		t.Errorf("unpark out of scope: %d, want 404", w.Code)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/purge", purgeForm("alpha-db")); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Wait for the next inventory update") {
		t.Errorf("purge before the update: %d %s", w.Code, w.Body)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/alpha-db/unpark", url.Values{"zabbix_id": {zid}}); w.Code != http.StatusSeeOther {
		t.Fatalf("unpark: %d %s", w.Code, w.Body)
	}
	if _, body := e.get(t, uAAdmin, "/hosts/alpha-db"); strings.Contains(body, "This host is parked.") {
		t.Error("still parked")
	}
}

// A parked host is renamed to the name of a retired host. Its page, purge and
// unpark act on the parked Zabbix host id, never on the name.
func TestParkedActionsFollowZabbixID(t *testing.T) {
	t.Parallel()
	e := newLeakEnv(t)
	ctx := context.Background()
	e.st.SetHistory(store.HistoryOptions{Enabled: true})
	snap := func(hs ...store.HostSnapshot) {
		t.Helper()
		if err := e.st.ReplaceSnapshot(ctx, hs); err != nil {
			t.Fatal(err)
		}
	}
	a := store.HostSnapshot{Name: "park-a", ZabbixID: "901", TenantID: "a"}
	b := store.HostSnapshot{Name: "db-old", ZabbixID: "902", TenantID: "a"}
	snap(a, b)
	snap(a) // b is retired
	if err := e.st.ParkHost(ctx, store.AllScope, "admin", "park-a", "off"); err != nil {
		t.Fatal(err)
	}
	snap()
	if err := e.st.SyncParkedHost(ctx, "901", "db-old", "a"); err != nil {
		t.Fatal(err)
	}
	code, body := e.get(t, uAAdmin, "/hosts/db-old")
	if code != http.StatusOK || !strings.Contains(body, `href="/hosts/park-a/history"`) || strings.Contains(body, `href="/hosts/db-old/history"`) ||
		!strings.Contains(body, `name="parked_id" value="901"`) || !strings.Contains(body, `name="zabbix_id" value="901"`) {
		t.Fatalf("parked page: %d %s", code, body)
	}
	f := purgeForm("db-old")
	f.Set("parked_id", "901")
	if w := e.postForm(t, hdr("b-admin@x", "pw-b-admin"), "/hosts/db-old/purge", f); w.Code != http.StatusNotFound {
		t.Fatalf("out of scope: %d", w.Code)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/db-old/purge", f); w.Code != http.StatusSeeOther {
		t.Fatalf("purge: %d %s", w.Code, w.Body)
	}
	if histHostExists(t, e, "park-a") || !histHostExists(t, e, "db-old") {
		t.Fatal("the purge deleted the history of the wrong host")
	}
	// a second submission of a stale unpark form must not unpark another host of the name
	c := store.HostSnapshot{Name: "db-old", ZabbixID: "903", TenantID: "a"}
	snap(c)
	if err := e.st.ParkHost(ctx, store.AllScope, "admin", "db-old", "off too"); err != nil {
		t.Fatal(err)
	}
	form := func() url.Values { return url.Values{"zabbix_id": {"903"}} }
	if w := e.postForm(t, uAAdmin, "/hosts/db-old/unpark", form()); w.Code != http.StatusSeeOther {
		t.Fatalf("unpark: %d %s", w.Code, w.Body)
	}
	if w := e.postForm(t, uAAdmin, "/hosts/db-old/unpark", form()); w.Code != http.StatusNotFound {
		t.Errorf("stale unpark: %d", w.Code)
	}
	if ids, err := e.st.ParkedIDs(ctx); err != nil || len(ids) != 1 || !ids["901"] {
		t.Errorf("parks after stale unpark: %v %v", ids, err)
	}
}
