package inventory

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// classOf runs pw_class of the agent library for a logical path whose files are at real.
func classOf(t *testing.T, logical, real string) string {
	t.Helper()
	cmd := exec.Command("bash", "-c", `. "$1"; pw_class "$2" "$3"; printf '%s' "$REPLY"`, "bash", "../../lab/agent/pw-classify.sh", logical, real)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("classify %s: %v", logical, err)
	}
	return string(out)
}

// A folder with a program is no data folder and no Compose stack, whatever the language of the program or its depth.
func TestClassifyDoesNotHidePrograms(t *testing.T) {
	for _, tool := range []string{"bash", "find", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	for name, tc := range map[string]struct{ file, data, compose string }{
		"data only": {"a/b/notes.txt", "data-dir", "compose-stack"},
		"node app":  {"server.js", "", ""},
		"java app":  {"lib/app.jar", "", ""},
		"library":   {"lib/x.so.1", "", ""},
		"war":       {"x.war", "", ""},
		"deep php":  {"a/b/c/d/e/index.php", "", ""},
		"deep tree": {"a/b/c/d/readme", "", ""},
	} {
		dir := filepath.Join(t.TempDir(), "app [1]*")
		writeFile(t, filepath.Join(dir, tc.file), "x\n", 0o644)
		if got := classOf(t, "/srv/app", dir); got != tc.data {
			t.Errorf("%s: class %q, want %q", name, got, tc.data)
		}
		writeFile(t, filepath.Join(dir, "compose.yaml"), "services: {}\n", 0o644)
		if got := classOf(t, "/opt/app", dir); got != tc.compose {
			t.Errorf("%s with a Compose file: class %q, want %q", name, got, tc.compose)
		}
	}
}

// Root reads no version file of any size.
func TestLangScriptSkipsHugeFiles(t *testing.T) {
	root := t.TempDir()
	big := strings.Repeat("x", 300*1024) + "\n"
	writeFile(t, filepath.Join(root, "opt/tool/VERSION"), "1.2.3\n"+big, 0o644)
	writeFile(t, filepath.Join(root, "opt/tool/tool"), "#!/bin/sh\n", 0o755)
	writeFile(t, filepath.Join(root, "usr/local/share/perl/5.36.0/x/META.json"), "{\n  \"name\" : \"Big\",\n  \"version\" : \"1.0\"\n}\n"+big, 0o644)
	writeFile(t, filepath.Join(root, "usr/local/lib/ruby/gems/3.2.0/specifications/rack-2.2.8.gemspec"), gemspec("rack", "2.2.8")+big, 0o644)
	for k := range rows(scanHost(t, root)) {
		t.Errorf("row %q from a file over the size limit", k)
	}
}

// The same program in two install folders is two modules.
func TestLangScriptProbeTwoInstalls(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"opt/one", "opt/two"} {
		writeFile(t, filepath.Join(root, d, "lib/GLPI/Agent/Version.pm"), "our $VERSION = \"1.7.2\";\n", 0o644)
	}
	n := 0
	for _, p := range scanHost(t, root).Packages {
		if p.Ecosystem == EcoProbe {
			n++
		}
	}
	if n != 2 {
		t.Errorf("probe rows = %d, want 2", n)
	}
}

// A .packlist and the META file of its distribution can be in different read chunks: no "unknown" row.
func TestLangScriptCPANAcrossChunks(t *testing.T) {
	root := t.TempDir()
	base := filepath.Join(root, "usr/local/share/perl/5.36.0")
	writeFile(t, filepath.Join(base, "0-meta/META.json"), "{\n  \"name\" : \"Zed-Lib\",\n  \"version\" : \"1.0\"\n}\n", 0o644)
	for i := range 600 {
		writeFile(t, filepath.Join(base, fmt.Sprintf("1-fill/d%03d/META.yml", i)), "abstract: fill\n", 0o644)
	}
	writeFile(t, filepath.Join(base, "auto/Zed/Lib/.packlist"), "/x\n", 0o644)
	r := rows(scanHost(t, root))
	if r["cpan Zed-Lib 1.0"] == "" || r["cpan Zed-Lib unknown"] != "" {
		t.Errorf("Zed-Lib rows: %q %q", r["cpan Zed-Lib 1.0"], r["cpan Zed-Lib unknown"])
	}
}

// A removed user of an https URL is remembered: such a repository is not named to GitHub.
func TestGitCheckoutPublicGitHub(t *testing.T) {
	row := func(p, remote string) string {
		return p + "\t" + remote + "\tabcdef0123456\tv1\t2026-01-01\n"
	}
	r, err := ParseGitCheckouts("#pw-v1 git\n" + row("/opt/a", "https://github.com/o/a.git") +
		row("/opt/b", "https://redacted@github.com/o/b") + row("/opt/c", "ssh://github.com/o/c"))
	if err != nil || len(r.Items) != 3 {
		t.Fatal(r, err)
	}
	for i, want := range []bool{true, false, false} {
		if c := r.Items[i]; c.PublicGitHub() != want || strings.Contains(c.Remote, "@") {
			t.Errorf("%+v: public %v, want %v", c, c.PublicGitHub(), want)
		}
	}
}

// An old agent sends four columns and removes a token without the mark: such a row is never public. The scheme of a
// marked URL is compared without case.
func TestGitCheckoutOldAgentAndSchemeCaseNotPublic(t *testing.T) {
	r, err := ParseGitCheckouts("#pw-v1 git\n/opt/a\thttps://github.com/o/private\tabcdef0123456\tv1\n" +
		"/opt/b\tHTTPS://redacted@github.com/o/b\tabcdef0123456\tv1\t2026-01-01\n" +
		"/opt/c\tHttps://ghp_secret@github.com/o/c\tabcdef0123456\tv1\t\n")
	if err != nil || len(r.Items) != 3 {
		t.Fatal(r, err)
	}
	for _, c := range r.Items {
		if c.PublicGitHub() || !c.HadCredentials || strings.Contains(c.Remote, "@") {
			t.Errorf("%+v: public %v", c, c.PublicGitHub())
		}
	}
}

// The script marks a removed user of an https URL, and a list file with no directory in it is no error.
func TestGitCheckoutsScriptRedacted(t *testing.T) {
	for _, b := range []string{"bash", "git", "find", "sed"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	root := t.TempDir()
	d := filepath.Join(root, "app")
	for _, args := range [][]string{{"init", "-q", d}, {"-C", d, "-c", "user.name=t", "-c", "user.email=t@example.net", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "x"},
		{"-C", d, "remote", "add", "origin", "https://ghp_secret@github.com/o/private.git"}} {
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	cmd := exec.Command("bash", "../../lab/agent/pw-git-checkouts.sh")
	cmd.Env = append(os.Environ(), "PW_GIT_DIRS="+root, "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	if err != nil || strings.Contains(string(out), "ghp_secret") || !strings.Contains(string(out), "\thttps://redacted@github.com/o/private.git\t") {
		t.Errorf("%v\n%s", err, out)
	}
}

// A file name with a line break does not add a path of its own to the list that root writes.
func TestDiscoverScriptNewlineName(t *testing.T) {
	for _, tool := range []string{"bash", "find", "timeout", "awk", "sort"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "root/bin/a\n/etc/injected"), "#!/bin/sh\n", 0o755)
	writeFile(t, filepath.Join(root, "root/bin/b\n/etc", "injected"), "#!/bin/sh\n", 0o755)
	out := filepath.Join(t.TempDir(), "discover.txt")
	cmd := exec.Command("bash", "../../lab/agent/pw-discover-scan.sh", out)
	cmd.Env = append(os.Environ(), "PW_ROOT="+root, "PW_AGENT_GROUP=nogroup-for-test")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "/etc") {
			t.Errorf("injected line %q in\n%s", l, b)
		}
	}
}

// The script marks the user of an https URL with a scheme in any case, and does not follow include.path of a checkout.
func TestGitCheckoutsScriptUpperSchemeAndNoIncludes(t *testing.T) {
	for _, b := range []string{"bash", "git", "find", "sed"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	mk := func(name string) string {
		d := filepath.Join(root, "opt", name)
		git("init", "-q", d)
		git("-C", d, "-c", "user.name=t", "-c", "user.email=t@example.net", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "x")
		return d
	}
	git("-C", mk("upper"), "remote", "add", "origin", "HTTPS://ghp_secret@github.com/o/upper.git")
	other := filepath.Join(root, "other.conf")
	writeFile(t, other, "[remote \"origin\"]\n\turl = https://github.com/o/included.git\n", 0o644)
	git("-C", mk("inc"), "config", "include.path", other)
	cmd := exec.Command("bash", "../../lab/agent/pw-git-checkouts.sh")
	cmd.Env = append(os.Environ(), "PW_GIT_DIRS="+filepath.Join(root, "opt"), "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.Output()
	s := string(out)
	if err != nil || strings.Contains(s, "ghp_secret") || !strings.Contains(s, "\tHTTPS://redacted@github.com/o/upper.git\t") || strings.Contains(s, "o/included") {
		t.Errorf("%v\n%s", err, s)
	}
}

// A candidate over the size cap is not read: the result says that it is partial.
func TestLangScanOversizeIsPartial(t *testing.T) {
	big := strings.Repeat("#\n", 140<<10) // 280 KiB, the cap is below 256 KiB
	for name, rel := range map[string]string{
		"gemspec": "usr/lib/ruby/gems/specifications/big-1.0.gemspec",
		"cpan":    "opt/x/perl5/Big/META.json",
		"probe":   "opt/glpi/inc/define.php",
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, rel), "#\n", 0o644)
			if scanHost(t, root).Truncated {
				t.Fatal("a small file must not mark the result partial")
			}
			writeFile(t, filepath.Join(root, rel), big, 0o644)
			if !scanHost(t, root).Truncated {
				t.Error("a file over the size cap must mark the result partial")
			}
		})
	}
}
