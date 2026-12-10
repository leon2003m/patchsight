package web

import (
	"context"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/knownrepo"
	"patchsight/internal/store"
)

func knownFixture(t *testing.T) *env {
	t.Helper()
	e := setup(t, false)
	err := e.st.ReplaceSnapshot(context.Background(), []store.HostSnapshot{
		{Name: "web1", ZabbixID: "1", Origin: &inventory.Origins{Known: true, Packages: []inventory.OutOfDistro{
			{Name: "docker-ce", Version: "5:27.0", Origin: "Docker", Label: "Docker CE", Repo: "download.docker.com/linux/debian bookworm"},
			{Name: "acme-tool", Version: "1.0", Origin: "Acme", Repo: "apt.acme.example/deb stable"},
			// calls itself Docker, comes from another repository: unknown source
			{Name: "fake", Version: "1.0", Origin: "Docker", Repo: "evil.example/docker bookworm"},
			{Name: "oldtool", Version: "1.0", Origin: "dpkg-status"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestKnownSourceLabelOnly(t *testing.T) {
	t.Parallel()
	e := knownFixture(t)
	const label = "known source: Docker, tracked"

	list := do(e, "GET", "/sources", viewer, nil).Body.String()
	if !strings.Contains(list, label) {
		t.Errorf("source list lacks the label:\n%s", list)
	}
	if strings.Count(list, "known source:") != 1 {
		t.Errorf("only Docker is a known source (%d labels)", strings.Count(list, "known source:"))
	}
	for _, want := range []string{`href="/sources/Acme"`, `href="/sources/dpkg-status"`} {
		if !strings.Contains(list, want) {
			t.Errorf("unknown source dropped from the list: %q", want)
		}
	}

	det := do(e, "GET", "/sources/Docker", viewer, nil).Body.String()
	if !strings.Contains(det, label) || !strings.Contains(det, "https://docs.docker.com/security/security-announcements/") ||
		!strings.Contains(det, "stay not scanned") {
		t.Errorf("detail page: label, advisory link or not-scanned note missing")
	}
	if strings.Contains(do(e, "GET", "/sources/Acme", viewer, nil).Body.String(), "known source:") {
		t.Error("unknown source got the label")
	}

	sw := do(e, "GET", "/hosts/web1/software", viewer, nil).Body.String()
	if strings.Count(sw, label) != 1 {
		t.Errorf("host software: want one label (docker-ce only), got %d", strings.Count(sw, label))
	}
	// still not covered: every outside package keeps its "not scanned" chip
	if n := strings.Count(sw, `>Not scanned</span>`); n < 4 {
		t.Errorf("not-scanned chips = %d, want at least 4 (label must not cover a package)", n)
	}
	if !strings.Contains(sw, "Other repository Docker") {
		t.Error("origin text removed")
	}
}

func TestKnownSourceLocalList(t *testing.T) {
	t.Parallel()
	e := knownFixture(t)
	set, err := knownrepo.Build([]knownrepo.Source{{ID: "acme", Name: "Acme Corp", RepoHosts: []string{"apt.acme.example/deb"}}})
	if err != nil {
		t.Fatal(err)
	}
	e.srv.knownRepos = set
	list := do(e, "GET", "/sources", viewer, nil).Body.String()
	if !strings.Contains(list, "known source: Acme Corp, tracked") {
		t.Errorf("local entry not applied:\n%s", list)
	}
}
