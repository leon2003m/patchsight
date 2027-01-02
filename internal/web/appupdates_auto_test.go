package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestAppUpdatesAutoDetected(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	ctx := context.Background()
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "alpha-web", ZabbixID: "alpha-web", TenantID: "a",
		Origin: &inventory.Origins{Known: true}, ContainersKnown: true, Containers: []inventory.Container{
			{Name: "labelled", ImageRef: "registry.example/x/labelled:1.0.0", ImageSource: "https://github.com/acme/labelled", State: "running"},
			{Name: "guessed", ImageRef: "ghcr.io/acme/guessed:1.0.0", State: "running"},
			{Name: "moving", ImageRef: "registry.example/x/moving:latest", ImageSource: "https://github.com/acme/labelled", ImageVersion: "1.0.0", State: "running"},
		}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.RecordGitCheckouts(ctx, "alpha-web", []inventory.GitCheckout{
		{Path: "/opt/tool", Remote: "https://github.com/acme/tool", Head: "abcdef0", Describe: "v1.0.0"},
		{Path: "/opt/private", Remote: "ssh://github.com/acme/private.git", Head: "abcdef1", Describe: "v1.0.0"},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, repo := range []string{"acme/labelled", "acme/guessed", "acme/tool", "acme/private", "acme/fork"} {
		if err := e.st.SaveRelease(ctx, repo, "v1.1.0", "release"); err != nil {
			t.Fatal(err)
		}
	}
	repos := func() string {
		r, err := e.st.MainRepos(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(r, " ")
	}
	page := func() string { return do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String() }
	if got := repos(); got != "acme/tool acme/labelled" {
		t.Errorf("checked repositories: %q", got)
	}
	b := page()
	for _, want := range []string{">tool<", ">labelled<", "detected automatically", "2 detected applications wait", `href="/hosts/alpha-web/software#main-software">alpha-web</a>: 2`} {
		if !strings.Contains(b, want) {
			t.Errorf("fleet page lacks %q", want)
		}
	}
	for _, not := range []string{">guessed<", ">private<"} {
		if strings.Contains(b, not) {
			t.Errorf("fleet page counts %q", not)
		}
	}
	if h := do(e.env, "GET", "/hosts/alpha-web/software", rGAdmin, nil).Body.String(); !strings.Contains(h, "detected automatically from the image label") || !strings.Contains(h, ">Reject<") {
		t.Error("host page lacks the automatic entry")
	} else if !strings.Contains(h, "version from the image label") || !strings.Contains(h, "version from the image tag") {
		t.Error("host page does not say where the version comes from")
	}
	// reject: it does not come back, also not after a new collection
	form := func(action, repo string) url.Values {
		return url.Values{"action": {action}, "kind": {"git"}, "ref": {"/opt/tool"}, "repo": {repo}}
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", form("remove", ""), true); c != http.StatusSeeOther {
		t.Fatalf("reject: %d", c)
	}
	if err := e.st.RecordGitCheckouts(ctx, "alpha-web", []inventory.GitCheckout{{Path: "/opt/tool", Remote: "https://github.com/acme/tool", Head: "abcdef0", Describe: "v1.0.0"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if b := page(); strings.Contains(b, ">tool<") || strings.Contains(repos(), "acme/tool") {
		t.Error("a rejected entry came back")
	}
	if h := do(e.env, "GET", "/hosts/alpha-web/software", rGAdmin, nil).Body.String(); !strings.Contains(h, "Rejected by an admin") {
		t.Error("host page does not say rejected")
	}
	// confirm with another repository, then remove: it stays rejected
	if c := e.postMain(t, rGAdmin, "alpha-web", form("confirm", "acme/fork"), true); c != http.StatusSeeOther {
		t.Fatalf("confirm: %d", c)
	}
	if b := page(); !strings.Contains(b, ">tool<") || !strings.Contains(b, "acme/fork") {
		t.Error("confirmed repository not used")
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", form("remove", ""), true); c != http.StatusSeeOther {
		t.Fatalf("remove: %d", c)
	}
	if strings.Contains(page(), ">tool<") {
		t.Error("a removed entry came back automatically")
	}
}

func TestAppUpdatesDemoData(t *testing.T) {
	t.Parallel()
	e := newMainEnv(t)
	seedShotApps(t, e.st, "alpha-web")
	b := do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String()
	for _, want := range []string{">netbox<", ">mailcow-dockerized<", "Security", "Feature", "detected automatically"} {
		if !strings.Contains(b, want) {
			t.Errorf("demo data: page lacks %q", want)
		}
	}
}
