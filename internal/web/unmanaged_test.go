package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func unmanagedEnv(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	res := func(items ...string) *inventory.Result[string] { return &inventory.Result[string]{Items: items} }
	snap := func(name, id string, files, procs *inventory.Result[string]) store.HostSnapshot {
		return store.HostSnapshot{Name: name, ZabbixID: id, Origin: &inventory.Origins{Known: true}, Files: files, Procs: procs, ContainersKnown: true, Lang: &inventory.LangScan{}}
	}
	hosts := []store.HostSnapshot{
		snap("web1", "1", res("/opt/app/bin", "/opt/<img src=x>"), res("/opt/app/bin")),
		snap("web2", "2", res("/opt/app/bin"), res()),
		snap("web3", "3", nil, nil), // delivered nothing: unknown
	}
	for i := 4; i < 14; i++ { // a path on many hosts: the row folds the host list and opens it in full
		hosts = append(hosts, snap("many"+string(rune('a'+i)), string(rune('a'+i)), res("/srv/shared/tool"), res()))
	}
	if err := e.st.ReplaceSnapshot(context.Background(), hosts); err != nil {
		t.Fatal(err)
	}
	return e
}

// The Unknown software page says plainly that the items are not scanned, lists each item once with its hosts, links
// every host to its Software tab with the filter, escapes the paths and sorts and pages on the server.
func TestUnknownSoftwarePage(t *testing.T) {
	e := unmanagedEnv(t)
	b := do(e, "GET", "/unmanaged", viewer, nil).Body.String()
	for _, want := range []string{"NOT scanned for CVEs", "not covered", "never means clean", "/opt/app/bin", "/srv/shared/tool",
		`href="/hosts/web1/software?origin=unmanaged&amp;q=%2Fopt%2Fapp%2Fbin"`, `href="/hosts/web2/software?origin=unmanaged&amp;q=%2Fopt%2Fapp%2Fbin"`,
		"data-serversort", `class="sortlink"`, "Items per page", "1 host delivered neither", "+7 more", `aria-current="page" href="/unmanaged">Unknown software`} {
		if !strings.Contains(b, want) && !strings.Contains(strings.ReplaceAll(b, ` class="on" aria-current="page"`, ` aria-current="page"`), want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(b, "<img src=x>") || !strings.Contains(b, "/opt/&lt;img src=x&gt;") {
		t.Error("a path is not escaped")
	}
	// the same path as a file and as a program is two items; the kind switch and the text filter narrow the list
	if b := do(e, "GET", "/unmanaged?kind=process", viewer, nil).Body.String(); !strings.Contains(b, "/opt/app/bin") || strings.Contains(b, "/srv/shared/tool") {
		t.Error("kind filter")
	}
	if b := do(e, "GET", "/unmanaged?q=SHARED", viewer, nil).Body.String(); !strings.Contains(b, "/srv/shared/tool") || strings.Contains(b, "/opt/app/bin") {
		t.Error("text filter")
	}
	// the folded host list opens in full, and sorting by hosts puts the widest row first
	full := do(e, "GET", "/unmanaged?kind=file&q=/srv/shared/tool&expand=1", viewer, nil).Body.String()
	if !strings.Contains(full, `href="/hosts/manym/software`) || strings.Contains(full, " more</a>") {
		t.Error("expanded row does not list every host")
	}
	asc := do(e, "GET", "/unmanaged?sort=hosts&dir=asc", viewer, nil).Body.String()
	desc := do(e, "GET", "/unmanaged?sort=hosts&dir=desc", viewer, nil).Body.String()
	if strings.Index(asc, "/srv/shared/tool") < strings.Index(asc, "/opt/app/bin") == (strings.Index(desc, "/srv/shared/tool") < strings.Index(desc, "/opt/app/bin")) {
		t.Error("the sort does not flip the rows")
	}
	// the fleet page is reachable from the host Software tab (unknown software view) and from the confirmations
	if b := do(e, "GET", "/hosts/web1/software?origin=unmanaged", viewer, nil).Body.String(); !strings.Contains(b, `href="/unmanaged">Unknown software</a>`) {
		t.Error("the host Software tab does not link /unmanaged")
	}
	if b := do(e, "GET", "/confirmations", viewer, nil).Body.String(); !strings.Contains(b, `href="/unmanaged"`) {
		t.Error("/confirmations does not link /unmanaged")
	}
	// hostile parameters fall back to defaults
	for _, p := range []string{"/unmanaged?sort=zzz&dir=sideways&page=-3&per=7", "/unmanaged?kind=bogus", "/unmanaged?page=99999"} {
		if w := do(e, "GET", p, viewer, nil); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	// a viewer without a role gets nothing
	if w := do(e, "GET", "/unmanaged", hdr("n@x", "nogroup"), nil); w.Code != 403 {
		t.Errorf("no role: %d", w.Code)
	}
}
