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

// A file that the agent classified is not unknown software: it is not in the first list and not in its counts, and it shows in its
// own list with its class and with the links to the host. The host Software tab has an origin for these files.
func TestUnknownSoftwarePageClassified(t *testing.T) {
	e := setup(t, false)
	files := &inventory.Result[string]{Items: []string{"/usr/local/bin/mine", "/opt/stack", "/opt/third-party"},
		Classes: map[string]string{"/usr/local/bin/mine": inventory.PathOwnScript, "/opt/stack": inventory.PathComposeStack}}
	if err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true},
		Files: files, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{}}}); err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/unmanaged", viewer, nil).Body.String()
	for _, want := range []string{"Recognised, not counted as unknown", "Own script", "Compose project", "/usr/local/bin/mine", "/opt/stack",
		`href="/hosts/web1/software?origin=classified&amp;q=%2Fopt%2Fstack"`, "not vulnerabilities", "1 item"} {
		if !strings.Contains(b, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// the first list holds the third-party path only
	first := b[:strings.Index(b, "Recognised, not counted as unknown")]
	if !strings.Contains(first, "/opt/third-party") || strings.Contains(first, "/usr/local/bin/mine") || strings.Contains(first, "/opt/stack") {
		t.Error("the unknown list holds a classified file or lacks the unknown one")
	}
	if !strings.Contains(b, `All <span class="tb">1</span>`) {
		t.Error("the kind switch counts a classified file")
	}
	// the host Software tab: the origin chip, the class text, no confirm link for a classified file
	tab := do(e, "GET", "/hosts/web1/software?origin=classified", viewer, nil).Body.String()
	for _, want := range []string{"Own scripts, Compose, data", "Own script (no package, not third-party software)", "Compose project (its containers are scanned apart)"} {
		if !strings.Contains(tab, want) {
			t.Errorf("software tab lacks %q", want)
		}
	}
	if strings.Contains(tab, "/opt/third-party") {
		t.Error("the classified origin lists an unknown file")
	}
}
