package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestContainersFleetPage(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	ctx := context.Background()
	d1, d2 := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	evil := `<img src=x onerror=alert(1)>`
	err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", ContainersKnown: true, Containers: []inventory.Container{
			{Name: "app", ImageRef: "reg/app:1", ImageDigest: d1, ComposeProject: "shop", State: "running", ScanRef: "reg/app@" + d1},
			{Name: evil, ImageRef: evil + ":1", State: "running", ComposeProject: evil, SkipReason: "no registry digest"}}},
		{Name: "web2", ZabbixID: "2", ContainersKnown: true, Containers: []inventory.Container{
			{Name: "app", ImageRef: "reg/app:2", ImageDigest: d2, State: "running", ScanRef: "reg/app@" + d2}}},
		{Name: "nodocker", ZabbixID: "3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveImageScan(ctx, d1, "reg/app@"+d1, "db", 0, []store.Finding{{Pkg: "p", Installed: "1", VulnID: "CVE-1", Severity: "CRITICAL", Status: "affected"}}); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/containers", viewer, nil).Body.String()
	for _, want := range []string{"reg/app", "2 digests", `<a href="/hosts/web1">web1</a>`, `<a href="/hosts/web2">web2</a>`, `<b>1</b> critical`,
		"1 host(s) have no current container list and no earlier one", "not scanned (pending)", "not scanned (skipped)", "no registry digest", `href="/containers">Containers</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// row expand: single-host count links to the host, rows carry the toggle markup
	for _, want := range []string{`<td class="num"><a href="/hosts/web1">1</a></td>`, `data-expand`, `data-toggle aria-expanded="false"`, `<tr class="usesrow" hidden><td colspan="8">`} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks row-expand markup %q", want)
		}
	}
	if !strings.Contains(b, `<script src="/static/rowexpand.js" defer></script>`) {
		t.Error("layout does not load rowexpand.js")
	}
	for _, bad := range []string{"<img src=x", "onerror=alert(1)>"} {
		if strings.Contains(b, bad) {
			t.Errorf("unescaped %q", bad)
		}
	}
	if !strings.Contains(b, "&lt;img src=x") {
		t.Error("hostile name not shown escaped")
	}
	// the not-scanned images never show a finding count
	i := strings.Index(b, "not scanned (pending)")
	row := b[i : i+strings.Index(b[i:], "</tr>")]
	if !strings.Contains(row, "unknown") || strings.Contains(row, "0C") {
		t.Errorf("pending image row: %s", row)
	}
	// search by compose project, container name and image ref
	for _, q := range []string{"shop", "app", "reg/app:2"} {
		if s := do(e, "GET", "/containers?q="+q, viewer, nil).Body.String(); !strings.Contains(s, "reg/app") {
			t.Errorf("search %q finds nothing", q)
		}
	}
	for _, p := range []string{"/containers?q=%3Cimg", "/containers?page=-1", "/containers?page=99999999999999999999", "/containers?q=" + strings.Repeat("a", 5000)} {
		w := do(e, "GET", p, viewer, nil)
		if w.Code != 200 || strings.Contains(w.Body.String(), "<img src=x") {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := do(e, "GET", "/containers", hdr("n@x", "nogroup"), nil); w.Code != 403 {
		t.Errorf("no group: %d", w.Code)
	}
}
