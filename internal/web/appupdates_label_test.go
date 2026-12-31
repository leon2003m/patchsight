package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// A version from the image label that is newer than the newest release, or that cannot be compared, is not
// accepted as current. A version from the tag is, and the version of an admin wins over the label.
func TestAppUpdatesUnconfirmedLabelVersion(t *testing.T) {
	t.Parallel()
	e := newRepoEnv(t)
	ctx := context.Background()
	ct := func(name, tag, label string) inventory.Container {
		return inventory.Container{Name: name, ImageRef: "registry.example/x/app:" + tag, ImageSource: "https://github.com/acme/app", ImageVersion: label, State: "running"}
	}
	if err := e.st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "alpha-web", ZabbixID: "alpha-web", TenantID: "a",
		Origin: &inventory.Origins{Known: true}, ContainersKnown: true, Containers: []inventory.Container{
			ct("frombase", "latest", "24.04"),
			ct("oddsuffix", "latest", "1.8.2-p3"),
			ct("oldlabel", "latest", "1.8.0"),
			ct("newtag", "9.0.0", ""),
		}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveRelease(ctx, "acme/app", "1.8.2", "release"); err != nil {
		t.Fatal(err)
	}
	// parts splits the fleet page into the update lists and the group "Version not confirmed".
	parts := func() (updates, unconfirmed string) {
		b := do(e.env, "GET", "/app-updates", rGAdmin, nil).Body.String()
		head, group, _ := strings.Cut(b, "<h2>Version not confirmed</h2>")
		group, rest, _ := strings.Cut(group, "</section>")
		return head + rest, group
	}
	updates, unconfirmed := parts()
	for _, want := range []string{">frombase<", ">oddsuffix<", "The image label says 24.04. The newest release is 1.8.2.",
		"PatchSight cannot compare it with the newest release 1.8.2.", `href="/hosts/alpha-web/software#main-software"`} {
		if !strings.Contains(unconfirmed, want) {
			t.Errorf("group lacks %q", want)
		}
	}
	if !strings.Contains(updates, ">oldlabel<") || !strings.Contains(updates, "2 not confirmed") {
		t.Error("an older label version must be an available update, and the header must count the others")
	}
	for _, not := range []string{">frombase<", ">oddsuffix<", ">newtag<"} {
		if strings.Contains(updates, not) {
			t.Errorf("update lists contain %q", not)
		}
	}
	if strings.Contains(unconfirmed, ">newtag<") || strings.Contains(unconfirmed, ">oldlabel<") {
		t.Error("group contains an accepted version")
	}
	host := func() string { return do(e.env, "GET", "/hosts/alpha-web/software", rGAdmin, nil).Body.String() }
	if h := host(); !strings.Contains(h, "Version not confirmed") || !strings.Contains(h, `aria-label="Installed version of frombase"`) ||
		strings.Contains(h, `aria-label="Installed version of newtag"`) {
		t.Error("host page: wrong text or version fields")
	}
	// the admin enters the version: it wins over the label
	form := func(ref, version string) url.Values {
		return url.Values{"action": {"confirm"}, "kind": {"docker"}, "ref": {ref}, "repo": {"acme/app"}, "version": {version}}
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", form("frombase", "not a version"), true); c != http.StatusBadRequest {
		t.Fatalf("bad version: %d", c)
	}
	if c := e.postMain(t, rGAdmin, "alpha-web", form("frombase", "1.7.0"), true); c != http.StatusSeeOther {
		t.Fatalf("confirm: %d", c)
	}
	updates, unconfirmed = parts()
	if strings.Contains(unconfirmed, ">frombase<") || !strings.Contains(updates, ">frombase<") || !strings.Contains(updates, ">1.7.0<") {
		t.Error("the version of the admin does not win over the label")
	}
	if h := host(); !strings.Contains(h, `value="1.7.0"`) || !strings.Contains(h, "version from the entry of an admin") || !strings.Contains(h, ">Save version<") {
		t.Error("host page does not show the version of the admin")
	}
}
