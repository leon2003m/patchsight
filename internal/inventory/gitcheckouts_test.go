package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStripURLCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/mailcow/mailcow-dockerized.git":             "https://github.com/mailcow/mailcow-dockerized.git",
		"https://user:secret@github.com/mailcow/mailcow-dockerized.git": "https://github.com/mailcow/mailcow-dockerized.git",
		"https://tok@en:p@ss@git.example.net:8443/o/r?x=1":              "https://git.example.net:8443/o/r",
		"https://oauth2:glpat-abc@gitlab.example.net/g/p.git":           "https://gitlab.example.net/g/p.git",
		"git@github.com:mailcow/mailcow-dockerized.git":                 "ssh://github.com/mailcow/mailcow-dockerized.git",
		"ssh://git:pw@github.com/o/r.git":                               "ssh://github.com/o/r.git",
		"file:///srv/repo":                                              "",
		"javascript:alert(1)":                                           "",
		"https://":                                                      "",
		"":                                                              "",
		"https://github.com/o/r\x01":                                    "",
	} {
		got := StripURLCredentials(in)
		if got != want {
			t.Errorf("StripURLCredentials(%q) = %q, want %q", in, got, want)
		}
		if strings.Contains(got, "secret") || strings.Contains(got, "glpat") || strings.Contains(got, "pw@") {
			t.Errorf("credentials left in %q", got)
		}
	}
}

const gitFixture = "#pw-v1 git\n" +
	"/opt/mailcow-dockerized\thttps://user:secret@github.com/mailcow/mailcow-dockerized.git\t0123456789abcdef0123456789abcdef01234567\t2024-12\n" +
	"/srv/app\tgit@github.com:acme/app.git\tabcdef0\tv1.2.3-5-g1a2b3c4\n" +
	"/srv/notag\t\tabcdef0\t\n" +
	"relative/path\thttps://github.com/o/r\tabcdef0\tv1\n" + // rejected: not absolute
	"/srv/bad\thttps://github.com/o/r\tnot-a-hash\tv1\n" + // rejected: HEAD
	"/srv/short\tx\n" // rejected: field count

func TestParseGitCheckouts(t *testing.T) {
	r, err := ParseGitCheckouts(gitFixture)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 3 || r.Rejected != 3 {
		t.Fatalf("items %d rejected %d: %+v", len(r.Items), r.Rejected, r.Items)
	}
	if got := r.Items[0].Remote; got != "https://github.com/mailcow/mailcow-dockerized.git" {
		t.Errorf("credentials must be stripped again on ingest: %q", got)
	}
	if r.Items[1].Remote != "ssh://github.com/acme/app.git" || r.Items[1].Describe != "v1.2.3-5-g1a2b3c4" || r.Items[2].Describe != "" {
		t.Errorf("items: %+v", r.Items)
	}
	if r, err := ParseGitCheckouts("#pw-v1 git\n@absent\n"); err != nil || !r.Absent || len(r.Items) != 0 {
		t.Errorf("absent: %+v %v", r, err)
	}
	if _, err := ParseGitCheckouts("#pw-v1 dpkg\n"); err == nil {
		t.Error("a wrong header must fail")
	}
}

func TestParseDockerImageSourceLabel(t *testing.T) {
	line := "immich\tghcr.io/immich-app/immich-server:v1.119.0\t\t\trunning\t\t\t\thttps://github.com/immich-app/immich\n"
	r, err := ParseDocker("#pw-v1 docker\n" + line +
		"old8\timg:1\t\t\trunning\t\t\t\n" + // the eight-field line of an older agent
		"old5\timg:1\t\t\trunning\n" +
		"bad\timg:1\t\t\trunning\t\t\t\thttps://user:pw@github.com/o/r\n" + // credentials: the label is dropped, the line stays
		"query\timg:1\t\t\trunning\t\t\t\thttps://example.net/x?y=1\n")
	if err != nil || len(r.Items) != 5 || r.Rejected != 0 {
		t.Fatalf("%v %+v", err, r)
	}
	if r.Items[0].ImageSource != "https://github.com/immich-app/immich" {
		t.Errorf("label: %q", r.Items[0].ImageSource)
	}
	for _, c := range r.Items[1:] {
		if c.ImageSource != "" {
			t.Errorf("%s: unexpected source %q", c.Name, c.ImageSource)
		}
	}
}

func TestImageVersion(t *testing.T) {
	for ref, want := range map[string]string{
		"ghcr.io/immich-app/immich-server:v1.119.0":   "1.119.0",
		"quay.io/keycloak/keycloak:26.0.5":            "26.0.5",
		"codeberg.org/forgejo/forgejo:9.0":            "9.0",
		"nginx:1.27-alpine":                           "1.27",
		"php:8.3.12-fpm-bookworm":                     "8.3.12",
		"postgres:16.4-alpine3.20":                    "16.4",
		"grafana/grafana:11.3.0-rc1":                  "11.3.0-rc1",
		"registry.local:5000/team/app:2.0.1":          "2.0.1",
		"app:latest":                                  "",
		"app:stable":                                  "",
		"app:16":                                      "", // major only
		"app":                                         "",
		"app:main":                                    "",
		"app:1.2.3@sha256:" + strings.Repeat("a", 64): "",
		"registry.local:5000/app":                     "", // a port is no tag
	} {
		v, ok := ImageVersion(ref)
		if v != want || ok != (want != "") {
			t.Errorf("ImageVersion(%q) = %q,%v want %q", ref, v, ok, want)
		}
	}
}

func TestImageRepoGuess(t *testing.T) {
	for ref, want := range map[string]string{
		"ghcr.io/immich-app/immich-server:v1.119.0": "immich-app/immich-server",
		"docker.io/vaultwarden/server:1.32.0":       "vaultwarden/server",
		"vaultwarden/server:1.32.0":                 "vaultwarden/server",
		"nginx:1.27":                                "",
		"library/nginx:1.27":                        "",
		"quay.io/keycloak/keycloak:26.0.5":          "",
		"lscr.io/linuxserver/sonarr:4.0":            "",
		"registry.local:5000/team/app:2.0.1":        "",
	} {
		if got := ImageRepoGuess(ref); got != want {
			t.Errorf("ImageRepoGuess(%q) = %q want %q", ref, got, want)
		}
	}
	for u, want := range map[string]string{
		"https://github.com/immich-app/immich":            "immich-app/immich",
		"https://github.com/o/r.git":                      "o/r",
		"https://www.github.com/o/r/":                     "o/r",
		"https://gitlab.com/o/r":                          "",
		"https://github.com/o/r/tree/main":                "",
		"https://github.com.evil.example/o/r":             "",
		"ssh://github.com/mailcow/mailcow-dockerized.git": "mailcow/mailcow-dockerized",
	} {
		if got := GitHubRepoFromURL(u); got != want {
			t.Errorf("GitHubRepoFromURL(%q) = %q want %q", u, got, want)
		}
	}
}

func TestPackageVersionAndGitTag(t *testing.T) {
	for in, want := range map[string]string{
		"1:2.4.1-3": "2.4.1", "6.1.2-1ubuntu1": "6.1.2", "3.2.4+dfsg-1": "3.2.4", "2.0~rc1-1": "2.0-rc1", "5.12": "5.12", "": "",
	} {
		if got := PackageVersion(in); got != want {
			t.Errorf("PackageVersion(%q) = %q want %q", in, got, want)
		}
	}
	if tag, ahead := GitTagVersion("v1.2.3-5-g1a2b3c4"); tag != "v1.2.3" || !ahead {
		t.Errorf("ahead: %q %v", tag, ahead)
	}
	if tag, ahead := GitTagVersion("2024-12"); tag != "2024-12" || ahead {
		t.Errorf("exact: %q %v", tag, ahead)
	}
}

// TestGitCheckoutsScript runs lab/agent/pw-git-checkouts.sh on a fixture with real git checkouts.
func TestGitCheckoutsScript(t *testing.T) {
	for _, b := range []string{"bash", "git", "find", "sed"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	root := t.TempDir()
	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.net", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mk := func(rel, remote string, tag bool) {
		d := filepath.Join(root, "opt", rel)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		run(d, "init", "-q")
		run(d, "commit", "-q", "--allow-empty", "-m", "x")
		if remote != "" {
			run(d, "remote", "add", "origin", remote)
		}
		if tag {
			run(d, "tag", "2024-12")
		}
	}
	mk("mailcow-dockerized", "https://deploy:hunter2@github.com/mailcow/mailcow-dockerized.git?token=abc", true)
	mk("deep/er/app", "git@github.com:acme/app.git", false)
	mk("a/b/c/toodeep", "https://github.com/o/r", false) // checkout 4 levels below: not found
	if err := os.MkdirAll(filepath.Join(root, "opt/notgit"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join("..", "..", "lab", "agent", "pw-git-checkouts.sh"))
	cmd.Env = append(os.Environ(), "PW_GIT_DIRS="+filepath.Join(root, "opt")+":/does/not/exist:relative", "PW_GIT_MAX=50", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	if strings.Contains(string(out), "hunter2") || strings.Contains(string(out), "token=") {
		t.Fatalf("credentials in the output:\n%s", out)
	}
	r, err := ParseGitCheckouts(string(out))
	if err != nil || r.Rejected != 0 {
		t.Fatalf("parse: %v %+v\n%s", err, r, out)
	}
	byName := map[string]GitCheckout{}
	for _, c := range r.Items {
		byName[strings.TrimPrefix(c.Path, root+"/opt/")] = c
	}
	if len(byName) != 2 {
		t.Fatalf("want 2 checkouts (depth 3 limit), got %+v", r.Items)
	}
	mc := byName["mailcow-dockerized"]
	if mc.Remote != "https://github.com/mailcow/mailcow-dockerized.git" || mc.Describe != "2024-12" || len(mc.Head) != 40 {
		t.Errorf("mailcow: %+v", mc)
	}
	if a := byName["deep/er/app"]; a.Remote != "ssh://github.com/acme/app.git" || a.Describe != "" {
		t.Errorf("app: %+v", a)
	}
	// the cap
	cmd = exec.Command("bash", filepath.Join("..", "..", "lab", "agent", "pw-git-checkouts.sh"))
	cmd.Env = append(os.Environ(), "PW_GIT_DIRS="+filepath.Join(root, "opt"), "PW_GIT_MAX=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err = cmd.Output(); err != nil || strings.Count(string(out), "\n") != 2 {
		t.Errorf("cap of 1 row: %v\n%s", err, out)
	}
}
