package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// fakeDpkgOwning makes a dpkg-query that owns exactly the given paths.
func (h *rpmHost) fakeDpkgOwning(paths ...string) {
	h.t.Helper()
	var cases []string
	for _, p := range paths {
		cases = append(cases, shellQuote(p))
	}
	body := "shift; shift; rc=1\nfor p; do case \"$p\" in\n"
	if len(cases) > 0 {
		body += strings.Join(cases, "|") + `) echo "owner: $p"; rc=0 ;;` + "\n"
	}
	body += "esac; done\nexit $rc"
	h.tool("dpkg-query", body)
	if p, err := exec.LookPath("timeout"); err == nil {
		_ = os.Symlink(p, filepath.Join(h.bin, "timeout"))
	}
}

func mkexec(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, "#!/bin/sh\n", 0o755)
}

func TestScriptUnmanagedFilesHomeAndTmp(t *testing.T) {
	h := newRPMHost(t)
	h.fakeDpkgOwning()
	root := t.TempDir()
	outside := t.TempDir()
	mkexec(t, filepath.Join(outside, "secret-tool"))
	mkexec(t, filepath.Join(root, "tmp/dropper"))
	writeFile(t, filepath.Join(root, "tmp/notes.txt"), "x", 0o644)
	mkexec(t, filepath.Join(root, "dev/shm/miner"))
	mkexec(t, filepath.Join(root, "var/tmp/a/b/tool"))
	mkexec(t, filepath.Join(root, "home/u/.cargo/bin/rg"))
	mkexec(t, filepath.Join(root, "home/u/go/bin/gopls"))
	mkexec(t, filepath.Join(root, "home/u/bin/mytool"))
	mkexec(t, filepath.Join(root, "root/run.sh"))
	// skipped trees
	mkexec(t, filepath.Join(root, "home/u/proj/node_modules/x/bin/tool"))
	mkexec(t, filepath.Join(root, "home/u/.cache/pip/helper"))
	mkexec(t, filepath.Join(root, "home/u/.cargo/registry/src/crate/build"))
	// a symlink in a bin folder is listed, a symlink to a folder outside is not followed
	if err := os.MkdirAll(filepath.Join(root, "home/u/.local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/true", filepath.Join(root, "home/u/.local/bin/pipx-tool")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "home/u/escape")); err != nil {
		t.Fatal(err)
	}
	out, errs, rc := h.run("pw-unmanaged-files.sh", "PW_ROOT="+root)
	if rc != 0 {
		t.Fatalf("rc=%d err=%q out=%q", rc, errs, out)
	}
	r, err := ParseUnmanagedFiles(out)
	if err != nil || r.Rejected != 0 || r.Truncated {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	got := append([]string(nil), r.Items...)
	sort.Strings(got)
	want := []string{
		"/dev/shm/miner", "/home/u/.cargo/bin/rg", "/home/u/.local/bin/pipx-tool", "/home/u/bin/mytool",
		"/home/u/go/bin/gopls", "/root/run.sh", "/tmp/dropper", "/var/tmp/a/b/tool",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestScriptUnmanagedFilesHomeCapAndOwned(t *testing.T) {
	h := newRPMHost(t)
	h.fakeDpkgOwning("/home/u/owned")
	root := t.TempDir()
	mkexec(t, filepath.Join(root, "home/u/owned"))
	for i := 0; i < 130; i++ {
		mkexec(t, filepath.Join(root, "tmp", "f"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+string(rune('a'+i/26))))
	}
	out, errs, rc := h.run("pw-unmanaged-files.sh", "PW_ROOT="+root)
	if rc != 0 {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	r, err := ParseUnmanagedFiles(out)
	// 130 programs in /tmp are over the cap of 100: the script merges them into the folder, nothing is cut
	if err != nil || r.Truncated || len(r.Items) != 1 || r.Items[0] != "/tmp" {
		t.Fatalf("%v truncated=%v items=%v", err, r.Truncated, r.Items)
	}
	for _, p := range r.Items {
		if p == "/home/u/owned" {
			t.Error("owned path listed")
		}
	}
}

// fakeProc builds a /proc directory: pid -> argv (nil = none) and the exe link target ("" = unreadable).
func fakeProc(t *testing.T, procs map[string]struct {
	argv []string
	exe  string
}) string {
	t.Helper()
	d := t.TempDir()
	for pid, p := range procs {
		if err := os.MkdirAll(filepath.Join(d, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(d, pid, "cmdline"), strings.Join(p.argv, "\x00")+"\x00", 0o644)
		writeFile(t, filepath.Join(d, pid, "cgroup"), "0::/user.slice\n", 0o644)
		if p.exe != "" {
			if err := os.Symlink(p.exe, filepath.Join(d, pid, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return d
}

func TestScriptUnmanagedProcsTmpHomeDeleted(t *testing.T) {
	h := newRPMHost(t)
	h.fakeDpkgOwning("/usr/bin/owned", "/usr/bin/perlfake")
	type pr = struct {
		argv []string
		exe  string
	}
	proc := fakeProc(t, map[string]pr{
		"100": {[]string{"./dropper", "-x"}, "/tmp/dropper (deleted)"},  // deleted executable from /tmp
		"101": {[]string{"rg"}, "/home/u/.cargo/bin/rg"},                // binary in ~/.cargo/bin
		"102": {[]string{"/dev/shm/miner"}, ""},                         // exe not readable: argv[0]
		"103": {[]string{"/usr/bin/owned"}, "/usr/bin/owned"},           // owned: not listed
		"104": {[]string{"/usr/bin/owned"}, "/usr/bin/owned (deleted)"}, // owned and replaced by an update: not listed
		"105": {[]string{"/opt/stray/bin/app"}, "/opt/stray/bin/app (deleted)"},
		"106": {[]string{"/usr/bin/perlfake", "/tmp/evil.pl"}, "/usr/bin/perlfake"}, // script in /tmp
	})
	out, errs, rc := h.run("pw-unmanaged-procs.sh", "PW_PROC="+proc)
	if rc != 0 {
		t.Fatalf("rc=%d err=%q out=%q", rc, errs, out)
	}
	r, err := ParseUnmanagedProcs(out)
	if err != nil || r.Rejected != 0 {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	got := append([]string(nil), r.Items...)
	sort.Strings(got)
	want := []string{
		"/dev/shm/miner", "/home/u/.cargo/bin/rg", "/opt/stray/bin/app (deleted)", "/tmp/dropper (deleted)", "/tmp/evil.pl",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestParseUnmanagedProcsDeleted(t *testing.T) {
	r, err := ParseUnmanagedProcs("#pw-v1 unmanaged-procs\n/tmp/x (deleted)\n/tmp/y (gone)\n/tmp/z (deleted) x\n")
	if err != nil || len(r.Items) != 1 || r.Items[0] != "/tmp/x (deleted)" || r.Rejected != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}
