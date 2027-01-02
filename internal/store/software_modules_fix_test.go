package store

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func checkout(path, remote, describe string) inventory.GitCheckout {
	return inventory.GitCheckout{Path: path, Remote: remote, Head: "0123456789abcdef0123456789abcdef01234567", Describe: describe, CommitDate: "2026-11-01"}
}

func unknownFiles(t *testing.T, s *Store, host string) string {
	t.Helper()
	d, ok, err := s.GetHostScoped(context.Background(), AllScope, host)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	return strings.Join(d.UnmanagedFileList, " ")
}

func hostRow(t *testing.T, s *Store) HostSummary {
	t.Helper()
	hs, err := s.ListHosts(context.Background())
	if err != nil || len(hs) != 1 {
		t.Fatal(hs, err)
	}
	return hs[0]
}

// A module below a folder, or a checkout below it, does not hide the folder: only the entry that is the module itself or its
// install folder is explained.
func TestModuleExplainsOnlyItsOwnEntry(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	files := []string{"/opt/glpi", "/srv/www", "/var/www/shop", "/opt/repos"}
	lang := []inventory.LangPackage{
		{Ecosystem: "probe", Name: "glpi", Version: "10.0.15", Path: "/opt/glpi", Count: 1, Main: true},
		{Ecosystem: "composer", Name: "acme/plugin", Version: "1.0.0", Path: "/srv/www/site/plugin/vendor/composer/installed.php", Count: 1},
		{Ecosystem: "composer", Name: "acme/shop", Version: "2.0.1", Path: "/var/www/shop/vendor/composer/installed.php", Count: 1},
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", lang, files, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{checkout("/opt/repos/one", "https://github.com/acme/one", "v1.0.0")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := unknownFiles(t, s, "srv"); got != "/opt/repos /srv/www" {
		t.Errorf("unknown files %q, want /opt/repos /srv/www", got)
	}
	if n := hostRow(t, s).UnmanagedFiles; n != 2 {
		t.Errorf("host count %d, want 2", n)
	}
}

// A git checkout that is not covered is a gap of its host; a checkout list updates the counts of the host at once.
func TestUncoveredGitCheckoutIsAGap(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour})
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", nil, []string{"/opt/tool"}, nil)}); err != nil {
		t.Fatal(err)
	}
	if h := hostRow(t, s); h.UnmanagedFiles != 1 || h.Apps != 0 {
		t.Fatalf("setup: %d files, %d gaps", h.UnmanagedFiles, h.Apps)
	}
	if err := s.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{checkout("/opt/tool", "https://github.com/acme/tool", "v1.2.3")}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if h := hostRow(t, s); h.UnmanagedFiles != 0 || h.Apps != 1 {
		t.Errorf("uncovered checkout: %d files, %d gaps, want 0 and 1", h.UnmanagedFiles, h.Apps)
	}
	st, err := s.HostStatus(ctx)
	if err != nil || st[0].Apps != 1 {
		t.Errorf("status gaps: %+v %v", st, err)
	}
	apps, err := s.NotCoveredAppsScoped(ctx, AllScope)
	if err != nil || len(apps) != 1 || apps[0].Name != "acme/tool" || apps[0].Ecosystem != "git" {
		t.Errorf("not covered list: %+v %v", apps, err)
	}
	if err := s.SaveAdvisories(ctx, "acme/tool", nil); err != nil {
		t.Fatal(err)
	}
	if h := hostRow(t, s); h.Apps != 0 {
		t.Errorf("covered checkout is no gap, got %d", h.Apps)
	}
}

// An old checkout list explains nothing and covers nothing; with the feature off no checkout is a module.
func TestGitCheckoutsExpireAndDisable(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour})
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", nil, []string{"/opt/tool"}, nil)}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAdvisories(ctx, "acme/tool", nil); err != nil {
		t.Fatal(err)
	}
	record := func() {
		if err := s.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{checkout("/opt/tool", "https://github.com/acme/tool", "v1.2.3")}, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	record()
	if err := s.ExpireGitCheckouts(ctx, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if h := hostRow(t, s); h.UnmanagedFiles != 0 || h.Apps != 0 {
		t.Fatalf("a current list: %d files, %d gaps", h.UnmanagedFiles, h.Apps)
	}
	if err := s.ExpireGitCheckouts(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if h := hostRow(t, s); h.UnmanagedFiles != 1 || h.Apps != 1 {
		t.Errorf("old list: %d files, %d gaps, want 1 and 1", h.UnmanagedFiles, h.Apps)
	}
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "srv")
	if err != nil || len(ms) != 1 || ms[0].Coverage != ModNotCovered || !strings.Contains(ms[0].Reason, "is old") {
		t.Errorf("old list module: %+v %v", ms, err)
	}
	if cs, err := s.GitCheckouts(ctx, "srv"); err != nil || len(cs) != 1 {
		t.Errorf("the rows stay for main software: %v %v", cs, err)
	}
	record()
	if err := s.DisableGitModules(ctx); err != nil {
		t.Fatal(err)
	}
	ms, err = s.SoftwareModulesScoped(ctx, AllScope, "srv")
	if h := hostRow(t, s); err != nil || len(ms) != 0 || h.UnmanagedFiles != 1 {
		t.Errorf("feature off: modules %+v, %d files, %v", ms, h.UnmanagedFiles, err)
	}
}

// The counts of a host follow a change of the module list alone: the files and programs are the same.
func TestModuleListChangeRefreshesHostCounts(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	glpi := []inventory.LangPackage{{Ecosystem: "probe", Name: "glpi", Version: "10.0.15", Path: "/opt/glpi", Count: 1, Main: true}}
	for i, step := range []struct {
		lang []inventory.LangPackage
		want int
	}{{glpi, 0}, {nil, 1}, {glpi, 0}} {
		if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", step.lang, []string{"/opt/glpi"}, nil)}); err != nil {
			t.Fatal(err)
		}
		if n := hostRow(t, s).UnmanagedFiles; n != step.want {
			t.Errorf("step %d: %d unknown files, want %d", i, n, step.want)
		}
	}
}

// The program row of a gem keeps its role when it is read back, so the scanner does not send the gem twice.
func TestHostLangPackagesKeepsMain(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", append(metaLang(), modLang()...), nil, nil)}); err != nil {
		t.Fatal(err)
	}
	ps, ok, err := s.HostLangPackages(ctx, "srv")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, p := range ps {
		want := p.Path == "/usr/local/bin/wayback_machine_downloader" || p.Path == "/usr/local/bin/ghost" || p.Ecosystem == "probe" ||
			(p.Ecosystem == "golang" && p.Name != "golang.org/x/net" && p.Name != "stdlib")
		if p.Main != want {
			t.Errorf("%s %s at %s: Main=%v", p.Ecosystem, p.Name, p.Path, p.Main)
		}
	}
}

// Only the public https form of a GitHub origin is named to GitHub.
func TestGitModuleReposArePublicOnly(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{modSnap("srv", "", nil, nil, nil)}); err != nil {
		t.Fatal(err)
	}
	token := checkout("/opt/e", "https://github.com/acme/token", "v1.0.0")
	token.HadCredentials = true
	if err := s.RecordGitCheckouts(ctx, "srv", []inventory.GitCheckout{
		checkout("/opt/a", "https://github.com/acme/public.git", "v1.0.0"),
		checkout("/opt/b", "ssh://github.com/acme/ssh.git", "v1.0.0"),
		checkout("/opt/c", "git@github.com:acme/scp.git", "v1.0.0"),
		checkout("/opt/d", "git://github.com/acme/gitproto", "v1.0.0"),
		token,
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	repos, err := s.GitModuleRepos(ctx)
	if err != nil || !slices.Equal(repos, []string{"acme/public"}) {
		t.Errorf("repos %v %v", repos, err)
	}
	s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour})
	ms, err := s.SoftwareModulesScoped(ctx, AllScope, "srv")
	if err != nil || len(ms) != 5 {
		t.Fatal(ms, err)
	}
	if m := moduleBy(t, ms, "/opt/b"); !strings.Contains(m.Reason, "not a public") {
		t.Errorf("private origin: %q", m.Reason)
	}
}

// A commit count that cannot be read is never "exactly at the tag".
func TestGitModuleVersionUnreadableAheadCount(t *testing.T) {
	t.Parallel()
	for _, n := range []string{strconv.FormatUint(math.MaxUint64, 10) + "0", "0"} {
		if _, tagged, ahead := gitModuleVersion("v1.0.0-"+n+"-g1a2b3c4", "2026-01-01"); tagged && ahead == 0 {
			t.Errorf("count %s reads as exactly at the tag", n)
		}
	}
}

// One path with two classes on two hosts keeps the hosts of each row.
func TestUnmanagedClassifiedHostsPerClass(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := context.Background()
	mk := func(name, class string) HostSnapshot {
		h := modSnap(name, "", nil, []string{"/srv/x"}, nil)
		h.Files.Classes = map[string]string{"/srv/x": class}
		return h
	}
	if err := s.ReplaceSnapshot(ctx, []HostSnapshot{mk("a", "compose-stack"), mk("b", "data-dir")}); err != nil {
		t.Fatal(err)
	}
	pg, err := s.UnmanagedFleetScoped(ctx, AllScope, "", "", UnmanagedSortPath, false, 25, 0, UnmanagedHostsListed)
	if err != nil || len(pg.Classified) != 2 {
		t.Fatal(pg.Classified, err)
	}
	for i, want := range []string{"compose-stack a", "data-dir b"} {
		it := pg.Classified[i]
		if got := it.Class + " " + strings.Join(it.Hosts, ","); got != want {
			t.Errorf("row %d: %q, want %q", i, got, want)
		}
	}
}
