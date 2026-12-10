package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func sourcesFixture(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	org := func(ps ...inventory.OutOfDistro) *inventory.Origins {
		return &inventory.Origins{Known: true, Packages: ps}
	}
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", Origin: org(
			inventory.OutOfDistro{Name: "docker-ce", Version: "5:27.0", Origin: "Docker"},
			inventory.OutOfDistro{Name: "zabbix-agent2", Version: "7.0.1", Origin: "Zabbix"},
			inventory.OutOfDistro{Name: "oldtool", Version: "1.0", Origin: "dpkg-status"})},
		{Name: "web2", ZabbixID: "2", Origin: org(
			inventory.OutOfDistro{Name: "docker-ce", Version: "5:26.0", Origin: "Docker"},
			inventory.OutOfDistro{Name: "docker-ce-cli", Version: "5:26.0", Origin: "Docker"})},
		{Name: "noorigin", ZabbixID: "3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestSourcesPages(t *testing.T) {
	t.Parallel()
	e := sourcesFixture(t)
	b := do(e, "GET", "/sources", viewer, nil).Body.String()
	for _, want := range []string{`href="/sources/Docker"`, `href="/sources/Zabbix"`, `href="/sources/dpkg-status"`, "1 of 3 host(s) did not report package origins",
		`data-serversort`, `class="sortlink" href="/sources?dir=desc&amp;sort=hosts"`, "Items per page", `href="/sources">Sources</a>`} {
		if !strings.Contains(b, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	// Docker: 2 hosts, 2 distinct packages (docker-ce, docker-ce-cli)
	if !strings.Contains(b, `<td class="num" data-label="Hosts">2</td><td class="num" data-label="Packages">2</td>`) {
		t.Errorf("Docker counts wrong:\n%s", b)
	}
	if !strings.Contains(b, `class="on" aria-current="page" href="/sources"`) {
		t.Errorf("nav entry not active")
	}
	// sort by hosts descending puts Docker first; the search narrows
	s := do(e, "GET", "/sources?sort=hosts&dir=desc", viewer, nil).Body.String()
	if strings.Index(s, "/sources/Docker") > strings.Index(s, "/sources/Zabbix") {
		t.Error("hosts desc order wrong")
	}
	q := do(e, "GET", "/sources?q=zab", viewer, nil).Body.String()
	if strings.Contains(q, `href="/sources/Docker"`) || !strings.Contains(q, `href="/sources/Zabbix"`) {
		t.Error("search wrong")
	}

	d := do(e, "GET", "/sources/Docker", viewer, nil).Body.String()
	for _, want := range []string{`href="/hosts/web1"`, `href="/hosts/web2"`, "2 host(s), 2 package(s)", `aria-current="true">Hosts</a>`} {
		if !strings.Contains(d, want) {
			t.Errorf("detail lacks %q", want)
		}
	}
	p := do(e, "GET", "/sources/Docker?tab=packages&sort=count&dir=desc", viewer, nil).Body.String()
	if !strings.Contains(p, "docker-ce-cli") || !strings.Contains(p, `<td class="num" data-label="Versions">2</td>`) {
		t.Errorf("packages tab wrong:\n%s", p)
	}
	if strings.Index(p, "docker-ce-cli") < strings.Index(p, "docker-ce <small>") && strings.Contains(p, "docker-ce <small>") {
		t.Error("count desc: docker-ce (2 hosts) must come before docker-ce-cli (1 host)")
	}
	if r := do(e, "GET", "/sources/Nope", viewer, nil); r.Code != http.StatusNotFound {
		t.Errorf("unknown source: %d", r.Code)
	}
	if r := do(e, "GET", "/sources/%3Cb%3E", viewer, nil); r.Code != http.StatusNotFound {
		t.Errorf("bad origin: %d", r.Code)
	}
}

func TestSourcesReadableNames(t *testing.T) {
	t.Parallel()
	e := setup(t, false)
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "h1", ZabbixID: "1", Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{
			{Name: "a", Version: "1", Origin: "._noble", Repo: "repo.example.org/aptly noble"},
			{Name: "b", Version: "1", Origin: "Zabbix"},
			{Name: "c", Version: "1", Origin: "aquasec"},
			{Name: "d", Version: "1", Origin: "dpkg-status"},
			{Name: "e", Version: "1", Origin: "._trixie"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := do(e, "GET", "/sources", viewer, nil).Body.String()
	for _, want := range []string{"repo.example.org/aptly noble", "Origin <code>._noble</code>", "Local .deb / no archive",
		`href="/sources/repo.example.org%2Faptly%20noble"`, "No configured archive carries these packages"} {
		if !strings.Contains(b, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	// case-insensitive: aquasec sorts before Zabbix
	if strings.Index(b, "/sources/aquasec") > strings.Index(b, "/sources/Zabbix") {
		t.Error("sort is case-sensitive")
	}
	if d := do(e, "GET", "/sources/repo.example.org%2Faptly%20noble", viewer, nil); d.Code != 200 || !strings.Contains(d.Body.String(), "h1") {
		t.Errorf("detail %d", d.Code)
	}
}
