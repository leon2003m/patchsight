package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// confEnvWith adds an unmanaged file to the web hosts of both tenants.
func confEnvWith(t *testing.T) *leakEnv {
	t.Helper()
	e := newLeakEnv(t)
	var snaps []store.HostSnapshot
	for i, h := range leakHosts {
		sn := store.HostSnapshot{Name: h.name, ZabbixID: strconv.Itoa(i + 1), TenantID: h.tenant, Ambiguous: h.ambiguous, IPs: []string{h.ip},
			Packages: leakPackages(h.tenant), Lang: leakLang(h.tenant), Origin: leakOrigins(h.tenant),
			Files: &inventory.Result[string]{Items: []string{"/opt/gate/bin/gated"}}, Procs: &inventory.Result[string]{}}
		snaps = append(snaps, sn)
	}
	if err := e.st.ReplaceSnapshot(context.Background(), snaps); err != nil {
		t.Fatal(err)
	}
	return e
}

func confForm(path string) url.Values {
	return url.Values{"kind": {"file"}, "path": {path}, "product": {"Gate"}, "vendor": {"acme"}, "cpe_product": {"gate"}, "version": {"2.5"}, "scope": {"host"}}
}

const confPathX = "/opt/gate/bin/gated"

func confCount(t *testing.T, e *leakEnv) int {
	t.Helper()
	cs, err := e.st.ListUnmanagedConfirmationsScoped(context.Background(), store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	return len(cs)
}

func TestConfirmUnmanagedRoles(t *testing.T) {
	t.Parallel()
	e := confEnvWith(t)
	post := func(h http.Header, host string, f url.Values) int {
		return e.postForm(t, h, "/hosts/"+host+"/confirm", f).Code
	}
	// a viewer is refused by the route; a tenant admin of another tenant gets 404
	for name, h := range map[string]http.Header{"g-viewer": uGViewer, "a-viewer": uAViewer} {
		if c := post(h, "alpha-web", confForm(confPathX)); c != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, c)
		}
	}
	if c := post(uAAdmin, "bravo-web", confForm(confPathX)); c != http.StatusNotFound {
		t.Errorf("other tenant's host: %d, want 404", c)
	}
	if n := confCount(t, e); n != 0 {
		t.Fatalf("%d confirmations written by refused requests", n)
	}
	// the admin of the tenant and a global admin may confirm
	if c := post(uAAdmin, "alpha-web", confForm(confPathX)); c != http.StatusSeeOther {
		t.Fatalf("tenant admin: %d", c)
	}
	if c := post(uGAdmin, "bravo-web", confForm(confPathX)); c != http.StatusSeeOther {
		t.Fatalf("global admin: %d", c)
	}
	if n := confCount(t, e); n != 2 {
		t.Fatalf("%d confirmations", n)
	}
	// invalid CPE: 400, nothing written
	bad := confForm("/opt/other")
	bad.Set("vendor", "ac:me")
	if c := post(uGAdmin, "alpha-web", bad); c != http.StatusBadRequest {
		t.Errorf("invalid cpe: %d", c)
	}
	if n := confCount(t, e); n != 2 {
		t.Errorf("%d confirmations", n)
	}
}

func TestConfirmUnmanagedCSRFEnforced(t *testing.T) {
	t.Parallel()
	e := confEnvWith(t)
	// no token
	w := do(e.env, "POST", "/hosts/alpha-web/confirm", withOrigin(uGAdmin), confForm(confPathX))
	if w.Code == http.StatusSeeOther || w.Code < 400 {
		t.Errorf("no csrf token: %d", w.Code)
	}
	c, _ := e.session(t, uGAdmin)
	f := confForm(confPathX)
	f.Set("csrf_token", strings.Repeat("0", 64))
	if w := do(e.env, "POST", "/hosts/alpha-web/confirm", withOrigin(uGAdmin), f, c); w.Code < 400 {
		t.Errorf("wrong csrf token: %d", w.Code)
	}
	if n := confCount(t, e); n != 0 {
		t.Errorf("a request without a valid csrf token wrote %d confirmations", n)
	}
}

func TestConfirmUnmanagedPagesAndEditRemove(t *testing.T) {
	t.Parallel()
	e := confEnvWith(t)
	// before: the entry is offered for confirmation to an admin only, and is not covered
	b := do(e.env, "GET", "/hosts/alpha-web/software?origin=unmanaged", uAAdmin, nil).Body.String()
	if !strings.Contains(b, "Confirm what this is") || !strings.Contains(b, "not scanned") {
		t.Errorf("admin page before: %s", b)
	}
	if b := do(e.env, "GET", "/hosts/alpha-web/software?origin=unmanaged", uAViewer, nil).Body.String(); strings.Contains(b, "Confirm what this is") {
		t.Error("a viewer is offered the confirm link")
	}
	if w := do(e.env, "GET", "/hosts/alpha-web/confirm?kind=file&path="+url.QueryEscape(confPathX), uAViewer, nil); w.Code != http.StatusForbidden {
		t.Errorf("viewer form: %d", w.Code)
	}
	if w := do(e.env, "GET", "/hosts/alpha-web/confirm?kind=file&path="+url.QueryEscape(confPathX), uAAdmin, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="csrf_token"`) {
		t.Errorf("admin form: %d", w.Code)
	}
	if c := e.postForm(t, uAAdmin, "/hosts/alpha-web/confirm", confForm(confPathX)).Code; c != http.StatusSeeOther {
		t.Fatalf("confirm: %d", c)
	}
	cs, _ := e.st.ListUnmanagedConfirmationsScoped(context.Background(), store.AllScope)
	id := cs[0].ID
	// the NVD data was not fetched: still not covered, with the confirmed line
	b = do(e.env, "GET", "/hosts/alpha-web/software?origin=unmanaged", uAViewer, nil).Body.String()
	for _, s := range []string{"Not scanned: NVD data pending", "last confirmed", "a-admin@x", "Gate 2.5"} {
		if !strings.Contains(b, s) {
			t.Errorf("software page after confirm: %q missing", s)
		}
	}
	if strings.Contains(b, ">Covered, no findings<") {
		t.Error("covered before any NVD data was fetched")
	}
	// the NVD data arrived, no CVE: the distinct wording
	if err := e.st.SaveNVD(context.Background(), "a:acme:gate", nil, true); err != nil {
		t.Fatal(err)
	}
	as, err := e.st.ListAssetsScoped(context.Background(), store.AllScope)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range as {
		if store.IsUnmanagedAsset(a.ID) {
			if err := e.st.SaveMatchedAssetFindings(context.Background(), a, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if b := do(e.env, "GET", "/hosts/alpha-web/software?origin=unmanaged", uAViewer, nil).Body.String(); !strings.Contains(b, ">Covered, no findings<") {
		t.Errorf("confirmed zero-finding wording missing: %s", b)
	}
	// list and detail pages; the other tenant cannot see them
	if b := do(e.env, "GET", "/confirmations", uAViewer, nil).Body.String(); !strings.Contains(b, confPathX) || !strings.Contains(b, "a-admin@x") {
		t.Errorf("list: %s", b)
	}
	if b := do(e.env, "GET", "/confirmations", uGViewer, nil).Body.String(); !strings.Contains(b, confPathX) {
		t.Error("global viewer list")
	}
	detail := "/confirmations/" + strconv.FormatInt(id, 10)
	if w := do(e.env, "GET", detail, uAViewer, nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Remove this confirmation") {
		t.Errorf("viewer detail: %d", w.Code)
	}
	if w := do(e.env, "GET", detail, uAAdmin, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Remove this confirmation") {
		t.Errorf("admin detail: %d", w.Code)
	}
	if b := do(e.env, "GET", "/confirmations", hdr("b-admin@x", "pw-b-admin"), nil); strings.Contains(b.Body.String(), confPathX) {
		// tenant b has a viewer group in the fixture only when configured; the path must not leak
		t.Error("another tenant sees the confirmation")
	}
	// edit and remove: viewers refused, another tenant's admin 404
	edit := url.Values{"product": {"Gate"}, "vendor": {"acme"}, "cpe_product": {"gate"}, "version": {"2.6"}}
	if c := e.postForm(t, uAViewer, detail+"/edit", edit).Code; c != http.StatusForbidden {
		t.Errorf("viewer edit: %d", c)
	}
	if c := e.postForm(t, uAAdmin, detail+"/edit", edit).Code; c != http.StatusSeeOther {
		t.Fatalf("edit: %d", c)
	}
	got, _, _ := e.st.GetUnmanagedConfirmationScoped(context.Background(), store.AllScope, id)
	if got.Version != "2.6" {
		t.Errorf("%+v", got)
	}
	if c := e.postForm(t, uAViewer, detail+"/remove", url.Values{}).Code; c != http.StatusForbidden {
		t.Errorf("viewer remove: %d", c)
	}
	if n := confCount(t, e); n != 1 {
		t.Fatalf("%d", n)
	}
	noBox := e.postForm(t, uAAdmin, detail+"/remove", url.Values{})
	if noBox.Code != http.StatusBadRequest || !strings.Contains(noBox.Body.String(), "Tick the box to confirm the removal, then try again.") {
		t.Errorf("remove without the box: %d", noBox.Code)
	}
	if n := confCount(t, e); n != 1 {
		t.Fatalf("removed without the box: %d left", n)
	}
	if c := e.postForm(t, uAAdmin, detail+"/remove", url.Values{"understand": {"1"}}).Code; c != http.StatusSeeOther {
		t.Fatalf("remove: %d", c)
	}
	if n := confCount(t, e); n != 0 {
		t.Errorf("%d confirmations left", n)
	}
	if w := do(e.env, "GET", detail, uAAdmin, nil); w.Code != http.StatusNotFound {
		t.Errorf("removed detail: %d", w.Code)
	}
}

// A custom product named like a distribution package shows a text hint on the
// form and on the detail page, and is still confirmed.
func TestConfirmUnmanagedNameCollisionHint(t *testing.T) {
	t.Parallel()
	e := confEnvWith(t)
	f := confForm(confPathX)
	f.Set("product", "openssl")
	f.Set("cpe_product", "openssl")
	if c := e.postForm(t, uAAdmin, "/hosts/alpha-web/confirm", f).Code; c != http.StatusSeeOther {
		t.Fatalf("confirm: %d", c)
	}
	cs, _ := e.st.ListUnmanagedConfirmationsScoped(context.Background(), store.AllScope)
	if len(cs) != 1 {
		t.Fatalf("%d confirmations", len(cs))
	}
	for _, u := range []string{"/confirmations/" + strconv.FormatInt(cs[0].ID, 10), "/hosts/alpha-web/confirm?kind=file&path=" + url.QueryEscape(confPathX)} {
		if b := do(e.env, "GET", u, uAAdmin, nil).Body.String(); !strings.Contains(b, "Same name") || !strings.Contains(b, "operating-system package openssl") {
			t.Errorf("%s: collision hint missing: %s", u, b)
		}
	}
	// a product without a collision shows no hint
	if b := do(e.env, "GET", "/hosts/alpha-web/software?origin=unmanaged", uAAdmin, nil).Body.String(); strings.Contains(b, "Same name") {
		t.Error("hint on the software page")
	}
}
