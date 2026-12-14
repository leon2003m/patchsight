package web

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestCryptoLibrariesPages(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "host-a", ZabbixID: "1", PackagesAt: time.Now(), Packages: []inventory.Package{pk("libssl3", "3.0.11-1~deb12u2", "openssl"), pk("curl", "7.1", "curl")}},
		{Name: "host-b", ZabbixID: "2", PackagesAt: time.Now(), Packages: []inventory.Package{pk("libssl3", "3.0.13-1~deb12u1", "openssl"), pk("libgnutls30", "3.7.9-2", "gnutls28")}},
		{Name: "old1", ZabbixID: "3", PackagesAt: time.Now(), Stale: []string{"patchsight.dpkg"}, Packages: []inventory.Package{pk("libssl3", "1.1.1", "openssl")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string, group string) (int, string) {
		w := do(e, "GET", path, hdr("a@x", group), nil)
		return w.Code, w.Body.String()
	}
	code, body := get("/cryptography/libraries", "patchsight-viewer")
	if code != 200 || !strings.Contains(body, "libssl3") || !strings.Contains(body, "libgnutls30") || strings.Contains(body, "curl") {
		t.Fatalf("list: %d", code)
	}
	if !strings.Contains(body, `href="/cryptography"`) || !strings.Contains(body, "data-serversort") || !strings.Contains(body, "Items per page") {
		t.Error("nav entry, server sort or page size missing")
	}
	if !strings.Contains(body, "1 host has no current package list") {
		t.Error("coverage note missing")
	}
	// version filter
	_, body = get("/cryptography/libraries?q="+url.QueryEscape("libssl3 < 3.0.13"), "patchsight-viewer")
	if !strings.Contains(body, "3.0.11-1~deb12u2") || strings.Contains(body, "3.0.13-1~deb12u1") {
		t.Error("version filter")
	}
	// sort and paging keep working with a bad parameter
	if code, _ = get("/cryptography/libraries?sort=hosts&dir=desc&per=25&page=2", "patchsight-viewer"); code != 200 {
		t.Errorf("sorted page: %d", code)
	}
	if code, _ = get("/cryptography/libraries?sort=x%27%3Bdrop&per=999", "patchsight-viewer"); code != 200 {
		t.Errorf("bad params: %d", code)
	}
	// drill-down: host names link to the host page
	_, body = get("/cryptography/library?kind=os&name=libssl3&version="+url.QueryEscape("3.0.11-1~deb12u2"), "patchsight-viewer")
	if !strings.Contains(body, `href="/hosts/host-a"`) || strings.Contains(body, "host-b") {
		t.Errorf("drill-down: %s", body)
	}
	// only crypto libraries can be looked up; bad input is refused
	if code, _ = get("/cryptography/library?kind=os&name=curl&version=7.1", "patchsight-viewer"); code != 404 {
		t.Errorf("curl: %d", code)
	}
	if code, _ = get("/cryptography/library?kind=OS%00&name=x", "patchsight-viewer"); code != 400 {
		t.Errorf("bad kind: %d", code)
	}
	// the /cryptography overview links to the library page; no login, no page
	w := do(e, "GET", "/cryptography", hdr("a@x", "patchsight-viewer"), nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `href="/cryptography/libraries"`) {
		t.Errorf("overview: %d", w.Code)
	}
	if code, _ = get("/cryptography/libraries", ""); code == 200 {
		t.Error("page open without login")
	}
}
