package advisory

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// mainSnap is a host with a container, a vendor package with a pending upgrade, and (set later) a git checkout.
func mainSnap(host string) store.HostSnapshot {
	return store.HostSnapshot{Name: host, ZabbixID: host, PackagesAt: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC), TenantID: "t1", Origin: &inventory.Origins{Known: true,
		Packages: []inventory.OutOfDistro{{Name: "graylog-server", Version: "6.0.5-1", Origin: "Graylog"}}},
		Files: &inventory.Result[string]{}, Procs: &inventory.Result[string]{}, ContainersKnown: true, Lang: &inventory.LangScan{GeneratedAt: time.Now()},
		Packages: []inventory.Package{{Name: "graylog-server", Version: "6.0.5-1", Arch: "all", SourceName: "graylog-server", SourceVersion: "6.0.5-1"},
			{Name: "opensearch", Version: "1:2.11.0-2", Arch: "amd64", SourceName: "opensearch", SourceVersion: "1:2.11.0-2"}},
		Containers: []inventory.Container{
			{Name: "immich", ImageRef: "ghcr.io/immich-app/immich-server:v1.119.0", State: "running", ImageSource: "https://github.com/immich-app/immich"},
			{Name: "db", ImageRef: "postgres:16", State: "running"},
			{Name: "web", ImageRef: "nginx:latest", State: "running"}}}
}

func TestMainSoftwareCandidatesAndConfirm(t *testing.T) {
	ctx := context.Background()
	st, clock := detectStore(t, detectPolicy, mainSnap("h1"))
	_ = clock
	if err := st.RecordGitCheckouts(ctx, "h1", []inventory.GitCheckout{{Path: "/opt/mailcow-dockerized", Remote: "https://u:p@github.com/mailcow/mailcow-dockerized.git", Head: "abcdef0", Describe: "2024.12-3-gabcdef0"}}, *clock); err != nil {
		t.Fatal(err)
	}
	co, err := st.GitCheckouts(ctx, "h1")
	if err != nil || len(co) != 1 || strings.Contains(co[0].Remote, "u:p") {
		t.Fatalf("credentials must be stripped on ingest: %+v %v", co, err)
	}
	conf, cands, ok, err := st.HostMainSoftware(ctx, store.AllScope, "h1")
	// the image source label counts by itself; the git remote had credentials, so it waits for an admin
	if err != nil || !ok || len(conf) != 1 || conf[0].Ref != "immich" || !conf[0].Auto || conf[0].Confirmed {
		t.Fatalf("%v %v %+v", err, ok, conf)
	}
	by := map[string]store.MainSoftware{}
	for _, c := range append(conf, cands...) {
		by[c.Kind+":"+c.Ref] = c
	}
	// git: the repository comes from the remote, the version is the tag, HEAD is after it
	if g := by["git:/opt/mailcow-dockerized"]; g.Repo != "mailcow/mailcow-dockerized" || g.Compare != "2024.12" || !g.Ahead {
		t.Errorf("git candidate: %+v", g)
	}
	// docker: the label wins over the name; "latest" and a major-only tag are no candidates
	if d := by["docker:immich"]; d.Repo != "immich-app/immich" || d.Compare != "1.119.0" || !strings.Contains(d.RepoHint, "label") {
		t.Errorf("docker candidate: %+v", d)
	}
	if _, bad := by["docker:web"]; bad {
		t.Error("tag latest must not be a candidate")
	}
	if _, bad := by["docker:db"]; bad {
		t.Error("a major-only tag must not be a candidate")
	}
	// pkg: only the vendor package, no suggested repository
	if p := by["pkg:graylog-server"]; p.Compare != "6.0.5" || p.Repo != "" {
		t.Errorf("pkg candidate: %+v", p)
	}
	if _, bad := by["pkg:opensearch"]; bad {
		t.Error("a distribution package is no candidate")
	}
	// only the automatic entry is checked before the admin confirms
	if m, _ := st.MainSoftwareAll(ctx); len(m) != 1 || !m[0].Auto {
		t.Fatalf("unconfirmed entries are checked: %+v", m)
	}
	if err := st.ConfirmMainSoftware(ctx, store.AllScope, "admin", "h1", store.MainDocker, "immich", "immich-app/immich", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmMainSoftware(ctx, store.AllScope, "admin", "h1", store.MainDocker, "nope", "o/r", ""); err == nil {
		t.Error("an item that is not on the host must be refused")
	}
	if err := st.ConfirmMainSoftware(ctx, store.AllScope, "admin", "h1", store.MainGit, "/opt/mailcow-dockerized", "", ""); err == nil {
		t.Error("a git entry needs a repository")
	}
	if err := st.ConfirmMainSoftware(ctx, store.AllScope, "admin", "h1", store.MainManual, "AdGuardHome", "AdguardTeam/AdGuardHome", "0.107.52"); err != nil {
		t.Fatal(err)
	}
	if err := st.ConfirmMainSoftware(ctx, store.Scope{}, "admin", "h1", store.MainManual, "X", "o/r", "1.0"); err == nil {
		t.Error("a host outside the scope must be refused")
	}
	all, _ := st.MainSoftwareAll(ctx)
	if len(all) != 2 {
		t.Fatalf("confirmed: %+v", all)
	}
	for _, m := range all {
		if m.Kind == store.MainManual && (m.Installed != "0.107.52" || m.VersionAt == "") {
			t.Errorf("manual: %+v", m)
		}
	}
	if repos, _ := st.MainRepos(ctx); len(repos) != 2 {
		t.Errorf("repos: %v", repos)
	}
	// the host page no longer lists a confirmed item as a candidate
	_, cands, _, _ = st.HostMainSoftware(ctx, store.AllScope, "h1")
	for _, c := range cands {
		if c.Kind == store.MainDocker && c.Ref == "immich" {
			t.Error("confirmed item still a candidate")
		}
	}
}

func TestMainSoftwareNoticeCategoriesAndFilter(t *testing.T) {
	ctx := context.Background()
	st, clock := detectStore(t, detectPolicy, mainSnap("h1"))
	for _, c := range []struct{ kind, ref, repo, ver string }{
		{store.MainDocker, "immich", "immich-app/immich", ""},
		{store.MainManual, "AdGuardHome", "AdguardTeam/AdGuardHome", "0.107.52"},
		{store.MainPkg, "graylog-server", "", ""}, // no repository: by version number only
	} {
		if err := st.ConfirmMainSoftware(ctx, store.AllScope, "admin", "h1", c.kind, c.ref, c.repo, c.ver); err != nil {
			t.Fatal(err)
		}
	}
	// the package manager offers 6.1.0 (a minor step) for the vendor package
	snap := mainSnap("h1")
	snap.Upgradable = []inventory.Upgradable{{Name: "graylog-server", Current: "6.0.5-1", Candidate: "6.1.0-1"}}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{snap}); err != nil {
		t.Fatal(err)
	}
	gh := &fakeRelMulti{rels: map[string][]Release{
		"immich-app/immich":       {{Tag: "v1.119.3"}},  // patch only: a bug-fix release, never announced
		"AdguardTeam/AdGuardHome": {{Tag: "v0.107.60"}}, // patch of 0.107: bug-fix
	}}
	chat := &capture{}
	u := updater(st, gh, clock, UpdateTarget{Name: "matrix", Sender: chat})
	u.Once(ctx)
	// only the vendor package (version 6.0.5 -> 6.1.0, a feature release) may be announced, labelled "by version number only"
	if len(chat.msgs) != 1 {
		t.Fatalf("messages: %+v", chat.msgs)
	}
	m := chat.msgs[0]
	if !strings.Contains(m.Title, "Feature release") || !strings.Contains(m.Title, "graylog-server 6.1.0") || !strings.Contains(m.Text, "version number only") ||
		!strings.Contains(m.Link, "/software#main-software") {
		t.Errorf("message: %+v", m)
	}
	// a feature release of the container repository is announced
	gh.rels["immich-app/immich"] = []Release{{Tag: "v1.120.0"}}
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if len(chat.msgs) != 2 || !strings.Contains(chat.msgs[1].Title, "immich-app/immich v1.120.0") {
		t.Fatalf("feature release: %+v", chat.msgs)
	}
	// each repository was asked once per interval
	if gh.calls["immich-app/immich"] != 2 || gh.calls["AdguardTeam/AdGuardHome"] != 2 {
		t.Errorf("calls: %+v", gh.calls)
	}
	// same version again: not resent
	*clock = clock.Add(2 * time.Hour)
	u.Once(ctx)
	if len(chat.msgs) != 2 {
		t.Errorf("resent: %d", len(chat.msgs))
	}
}

func TestMainSoftwareSecurityFromPackageFindings(t *testing.T) {
	m := store.MainSoftware{Kind: store.MainPkg, Ref: "x", Present: true, Compare: "6.0.5", Candidate: "6.0.7-1", Fixed: []string{"6.0.6-1"}}
	if k, latest, by := MainUpdate(m); !k.Flags.Security || !k.ByVersion || latest != "6.0.7" || !by {
		t.Errorf("security: %+v %q %v", k, latest, by)
	}
	m.Fixed = nil
	if k, _, _ := MainUpdate(m); !k.Flags.Bugfix || k.Flags.Notable() {
		t.Errorf("patch only: %+v", k)
	}
	m.Present = false
	if k, _, _ := MainUpdate(m); k.Update {
		t.Errorf("gone from the host: %+v", k)
	}
}

// fakeRelMulti answers per repository and counts the calls.
type fakeRelMulti struct {
	rels  map[string][]Release
	calls map[string]int
}

func (f *fakeRelMulti) Releases(_ context.Context, repo string) ([]Release, error) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[repo]++
	return f.rels[repo], nil
}
func (f *fakeRelMulti) Tags(context.Context, string) ([]string, error) { return nil, nil }

// A container whose tag is no version takes the version of the image label. The tag wins over the label.
func TestMainSoftwareVersionFromImageLabel(t *testing.T) {
	snap := mainSnap("h1")
	const src = "https://github.com/acme/app"
	snap.Containers = []inventory.Container{
		{Name: "latest", ImageRef: "ghcr.io/acme/app:latest", State: "running", ImageSource: src, ImageVersion: "v2.3.4"},
		{Name: "untagged", ImageRef: "ghcr.io/acme/app", State: "running", ImageVersion: "2.3.4"},
		{Name: "tagged", ImageRef: "ghcr.io/acme/app:2.0.0", State: "running", ImageSource: src, ImageVersion: "9.9.9"},
		{Name: "word", ImageRef: "ghcr.io/acme/app:latest", State: "running", ImageSource: src, ImageVersion: "main"}}
	st, _ := detectStore(t, detectPolicy, snap)
	conf, cands, ok, err := st.HostMainSoftware(context.Background(), store.AllScope, "h1")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	by := map[string]store.MainSoftware{}
	for _, c := range append(conf, cands...) {
		if c.Kind == store.MainDocker {
			by[c.Ref] = c
		}
	}
	if m := by["latest"]; !m.Auto || m.Compare != "2.3.4" || m.VersionFrom != store.VersionFromLabel {
		t.Errorf("latest: %+v", m)
	}
	if m := by["untagged"]; m.Auto || m.Compare != "2.3.4" || m.VersionFrom != store.VersionFromLabel {
		t.Errorf("untagged without a source label is a candidate only: %+v", m)
	}
	if m := by["tagged"]; m.Compare != "2.0.0" || m.VersionFrom != store.VersionFromTag {
		t.Errorf("the tag wins: %+v", m)
	}
	if _, bad := by["word"]; bad {
		t.Error("a label that is no version must not make a candidate")
	}
}
