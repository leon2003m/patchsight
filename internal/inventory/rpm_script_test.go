package inventory

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// rpmHost is a fake host for the agent scripts of the RPM items: a directory with symlinks to the
// plain tools the scripts need and fake rpm, dnf, yum and zypper that print canned output. The scripts run with
// PATH set to that directory only, so a tool that is not linked is "not installed".
type rpmHost struct {
	t   *testing.T
	bin string
}

var plainTools = []string{"bash", "awk", "sort", "sed", "mktemp", "rm", "cat", "id", "uname", "tail", "head", "dirname", "readlink", "find", "ls", "tr", "cut", "stat", "env", "realpath", "grep"}

func newRPMHost(t *testing.T) *rpmHost {
	t.Helper()
	h := &rpmHost{t: t, bin: t.TempDir()}
	for _, b := range plainTools {
		p, err := exec.LookPath(b)
		if err != nil {
			if b == "bash" || b == "awk" || b == "sort" || b == "sed" {
				t.Skipf("%s not installed", b)
			}
			continue
		}
		if err := os.Symlink(p, filepath.Join(h.bin, b)); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("sort", "-V", "/dev/null").CombinedOutput(); err != nil {
		t.Skipf("sort has no -V: %s", out)
	}
	return h
}

// tool installs a fake tool (a shell script body).
func (h *rpmHost) tool(name, body string) {
	h.t.Helper()
	writeFile(h.t, filepath.Join(h.bin, name), "#!/bin/bash\n"+body+"\n", 0o755)
}

// fakeRPM makes an rpm that prints the installed list for the query format of pw-rpm.sh, "inst" for the
// "name.arch" format of pw-rpm-updates.sh, "vendor" for the origin format and "kern" for the kernel format.
func (h *rpmHost) fakeRPM(full, inst, vendor, kern string) {
	h.t.Helper()
	d := h.t.TempDir()
	for n, c := range map[string]string{"full": full, "inst": inst, "vendor": vendor, "kern": kern} {
		writeFile(h.t, filepath.Join(d, n), c, 0o644)
	}
	h.tool("rpm", `d=`+d+`
case "$*" in
  *"%{NAME}.%{ARCH}"*) cat "$d/inst" ;;
  *"%{VENDOR}"*) cat "$d/vendor" ;;
  *"%{NAME} %{VERSION}-%{RELEASE} %{ARCH}"*) cat "$d/kern" ;;
  *"--queryformat ''"*|*"-qf"*) [ "$1" = -qf ] && exit 1; exit 0 ;;
  *"-qa --queryformat"*) cat "$d/full" ;;
esac`)
}

// run runs a script of lab/agent with the fake PATH and returns its output, error output and exit status.
func (h *rpmHost) run(script string, env ...string) (string, string, int) {
	h.t.Helper()
	p, err := filepath.Abs("../../lab/agent/" + script)
	if err != nil {
		h.t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(h.bin, "bash"), p)
	cmd.Env = append([]string{"PATH=" + h.bin, "HOME=" + h.t.TempDir()}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	rc := 0
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			h.t.Fatal(err)
		}
		rc = ee.ExitCode()
	}
	return out.String(), errb.String(), rc
}

// shellQuote quotes s as one shell word.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

const fakeRpmFull = "bash\t\t5.1.8\t6.el9_1\tx86_64\tbash-5.1.8-6.el9_1.src.rpm\n" +
	"gpg-pubkey\t\t350d275d\t6237635f\t(none)\t(none)\n" +
	"openssl-libs\t1\t3.0.7\t24.el9\tx86_64\topenssl-3.0.7-24.el9.src.rpm\n" +
	"docker-ce\t3\t26.1.0\t1.el9\tx86_64\tdocker-ce-26.1.0-1.el9.src.rpm\n"

func TestScriptRpm(t *testing.T) {
	h := newRPMHost(t)
	h.fakeRPM(fakeRpmFull, "", "", "")
	out, errs, rc := h.run("pw-rpm.sh")
	if rc != 0 || errs != "" {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	r, err := ParseRpm(out)
	if err != nil || r.Rejected != 0 || len(r.Items) != 3 || r.Absent {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	if r.Items[0].Name != "bash" || r.Items[1].Version != "3:26.1.0-1.el9" && r.Items[1].Version != "1:3.0.7-24.el9" {
		t.Errorf("rows %+v", r.Items) // sorted by name: bash, docker-ce, openssl-libs
	}
	if strings.Contains(out, "gpg-pubkey") {
		t.Error("gpg-pubkey is listed")
	}

	// no rpm tool: absent, exit 0
	h2 := newRPMHost(t)
	out, _, rc = h2.run("pw-rpm.sh")
	if r, err := ParseRpm(out); rc != 0 || err != nil || !r.Absent {
		t.Errorf("no rpm: rc=%d %v %+v", rc, err, r)
	}
	// rpm without packages (a Debian host with the rpm tool): absent
	h2.fakeRPM("", "", "", "")
	out, _, rc = h2.run("pw-rpm.sh")
	if r, err := ParseRpm(out); rc != 0 || err != nil || !r.Absent {
		t.Errorf("empty database: rc=%d %v %+v", rc, err, r)
	}
	// a failing rpm: no header, non-zero (the item turns unsupported, never an empty clean list)
	h2.tool("rpm", "echo 'error: cannot open Packages database' >&2; exit 1")
	out, _, rc = h2.run("pw-rpm.sh")
	if rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("failing rpm: rc=%d out=%q", rc, out)
	}
}

const (
	fakeInst = "bash.x86_64\t5.1.8-6.el9_1\n" +
		"kernel-core.x86_64\t5.14.0-362.8.1.el9_3\n" +
		"kernel-core.x86_64\t5.14.0-427.13.1.el9_4\n" +
		"openssl-libs.x86_64\t1:3.0.7-24.el9\n" +
		"tzdata.noarch\t2024a-1.el9\n"
	fakeAvail = "bash\tx86_64\t5.1.8-9.el9\tbaseos\n" +
		"kernel-core\tx86_64\t5.14.0-503.11.1.el9_5\tbaseos\n" +
		"openssl-libs\tx86_64\t1:3.0.7-27.el9\tbaseos\n" +
		"tzdata\tnoarch\t0:2024a-1.el9\tbaseos\n" + // same version: no update
		"ghost\tx86_64\t1.0-1\tbaseos\n" + // not installed
		"bad name\tx86_64\t1.0-1\tbaseos\n"
)

func TestScriptRpmUpdates(t *testing.T) {
	h := newRPMHost(t)
	h.fakeRPM("", fakeInst, "", "")
	h.tool("dnf", `[ "$1 $2" = "-q -C" ] || exit 9
printf '%s' `+shellQuote(fakeAvail))
	out, errs, rc := h.run("pw-rpm-updates.sh")
	if rc != 0 || errs != "" {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	r, err := ParseRpmUpdates(out)
	// "bad name" is sent as @invalid (rejected, never skipped)
	if err != nil || r.Rejected != 1 || len(r.Items) != 3 {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	want := map[string]Upgradable{
		"bash":         {"bash", "5.1.8-6.el9_1", "5.1.8-9.el9", "baseos"},
		"kernel-core":  {"kernel-core", "5.14.0-427.13.1.el9_4", "5.14.0-503.11.1.el9_5", "baseos"}, // the highest installed one
		"openssl-libs": {"openssl-libs", "1:3.0.7-24.el9", "1:3.0.7-27.el9", "baseos"},
	}
	for _, u := range r.Items {
		if want[u.Name] != u {
			t.Errorf("%+v want %+v", u, want[u.Name])
		}
	}

	// nothing to upgrade: a header and no rows, which is a real "nothing to upgrade"
	h.tool("dnf", "exit 0")
	out, _, rc = h.run("pw-rpm-updates.sh")
	if r, err := ParseRpmUpdates(out); rc != 0 || err != nil || len(r.Items) != 0 || r.Absent {
		t.Errorf("none: rc=%d %v %+v", rc, err, r)
	}
	// dnf cannot read its cache: the script fails without a header
	h.tool("dnf", "echo 'Error: Cache-only enabled but no cache' >&2; exit 1")
	out, _, rc = h.run("pw-rpm-updates.sh")
	if rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("dnf failure: rc=%d out=%q", rc, out)
	}
	// no dnf, yum or zypper: absent
	h2 := newRPMHost(t)
	out, _, rc = h2.run("pw-rpm-updates.sh")
	if r, err := ParseRpmUpdates(out); rc != 0 || err != nil || !r.Absent {
		t.Errorf("absent: rc=%d %v %+v", rc, err, r)
	}
}

func TestScriptRpmUpdatesZypperAndYum(t *testing.T) {
	h := newRPMHost(t)
	h.fakeRPM("", "bash.x86_64\t4.4-150400.25.5\nglibc.x86_64\t2.31-150300.74.1\n", "", "")
	h.tool("zypper", `case "$*" in *list-updates*) ;; *) exit 9 ;; esac
cat <<'X'
S | Repository                                  | Name  | Current Version     | Available Version    | Arch
--+---------------------------------------------+-------+---------------------+----------------------+-------
v | SLE-Module-Basesystem15-SP5-Updates         | bash  | 4.4-150400.25.5     | 4.4-150400.25.9      | x86_64
v | Update repository with updates from SUSE    | glibc | 2.31-150300.74.1    | 2.31-150300.74.12.1  | x86_64
X`)
	out, errs, rc := h.run("pw-rpm-updates.sh")
	if rc != 0 || errs != "" {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	r, err := ParseRpmUpdates(out)
	if err != nil || r.Rejected != 0 || len(r.Items) != 2 {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	if r.Items[0].Candidate != "4.4-150400.25.9" && r.Items[1].Candidate != "4.4-150400.25.9" {
		t.Errorf("%+v", r.Items)
	}
	for _, u := range r.Items {
		if u.Name == "glibc" && u.OriginSuite != "Update_repository_with_updates_from_SUSE" {
			t.Errorf("repository not made safe: %q", u.OriginSuite)
		}
	}

	y := newRPMHost(t)
	y.fakeRPM("", "bash.x86_64\t4.2.46-34.el7\n", "", "")
	y.tool("yum", `printf '\nbash.x86_64    4.2.46-35.el7_9    updates\nObsoleting Packages\nold.x86_64   1-1   x\n'; exit 100`)
	out, _, rc = y.run("pw-rpm-updates.sh")
	r, err = ParseRpmUpdates(out)
	if rc != 0 || err != nil || len(r.Items) != 1 || r.Items[0] != (Upgradable{"bash", "4.2.46-34.el7", "4.2.46-35.el7_9", "updates"}) {
		t.Errorf("yum: rc=%d %v %+v\n%s", rc, err, r, out)
	}
	y.tool("yum", "exit 1")
	if out, _, rc = y.run("pw-rpm-updates.sh"); rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("yum failure: rc=%d out=%q", rc, out)
	}
}

func TestScriptRpmOrigin(t *testing.T) {
	h := newRPMHost(t)
	h.fakeRPM("", "", ""+
		"bash\t5.1.8-6.el9\tRocky Enterprise Software Foundation\n"+
		"redhat-logos\t90.4-2.el9\tRed Hat, Inc.\n"+
		"gpg-pubkey\t350d275d-6237635f\t(none)\n"+
		"docker-ce\t3:26.1.0-1.el9\tDocker, Inc.\n"+
		"epel-release\t9-7.el9\tFedora Project\n"+
		"mytool\t0:1.0-1\t(none)\n"+
		"odd\t1.0-1\t<script>\"x\"\n", "")
	osr := filepath.Join(t.TempDir(), "os-release")
	writeFile(t, osr, "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.3\"\n", 0o644)
	out, errs, rc := h.run("pw-rpm-origin.sh", "PW_OS_RELEASE="+osr)
	if rc != 0 || errs != "" {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	o, err := ParseRpmOrigin(out)
	if err != nil || !o.Known || o.Rejected != 0 || len(o.Packages) != 4 {
		t.Fatalf("%v %+v\n%s", err, o, out)
	}
	got := map[string]string{}
	for _, p := range o.Packages {
		got[p.Name] = p.Origin
	}
	for name, origin := range map[string]string{"docker-ce": "Docker-Inc.", "epel-release": "Fedora-Project", "mytool": "unknown-vendor", "odd": "script-x"} {
		if got[name] != origin {
			t.Errorf("%s: origin %q want %q", name, got[name], origin)
		}
	}
	// an OS that is not known: no rows, never "all fine"
	writeFile(t, osr, "ID=arch\n", 0o644)
	out, _, rc = h.run("pw-rpm-origin.sh", "PW_OS_RELEASE="+osr)
	if o, err := ParseRpmOrigin(out); rc != 0 || err != nil || o.Known || len(o.Packages) != 0 {
		t.Errorf("unknown distro: rc=%d %v %+v", rc, err, o)
	}
	// no rpm: absent
	out, _, rc = newRPMHost(t).run("pw-rpm-origin.sh", "PW_OS_RELEASE="+osr)
	if o, err := ParseRpmOrigin(out); rc != 0 || err != nil || !o.Absent {
		t.Errorf("absent: rc=%d %v %+v", rc, err, o)
	}
}

func TestScriptDpkgItemsAbsentWithoutDpkg(t *testing.T) {
	h := newRPMHost(t)
	for script, parse := range map[string]func(string) (bool, error){
		"pw-dpkg.sh":           func(s string) (bool, error) { r, err := ParseDpkg(s); return r.Absent, err },
		"pw-apt-upgradable.sh": func(s string) (bool, error) { r, err := ParseUpgradable(s); return r.Absent, err },
		"pw-dpkg-origin.sh":    func(s string) (bool, error) { o, err := ParseDpkgOrigin(s); return o.Absent, err },
	} {
		out, errs, rc := h.run(script)
		if abs, err := parse(out); rc != 0 || err != nil || !abs {
			t.Errorf("%s: rc=%d err=%v absent=%v out=%q stderr=%q", script, rc, err, abs, out, errs)
		}
	}
}

const (
	kernRHEL = "kernel-core 5.14.0-362.8.1.el9_3 x86_64\nkernel-modules 5.14.0-362.8.1.el9_3 x86_64\nkernel 5.14.0-362.8.1.el9_3 x86_64\nbash 5.1.8-6.el9 x86_64\n"
	kernSUSE = "kernel-default 5.14.21-150500.55.39.1 x86_64\nkernel-default 5.14.21-150500.55.44.1 x86_64\nglibc 2.31-1 x86_64\n"
)

func TestScriptRebootRpm(t *testing.T) {
	h := newRPMHost(t)
	none := filepath.Join(t.TempDir(), "none")
	run := func(kern, rel string, extra ...string) string {
		h.fakeRPM("", "", "", kern)
		out, _, rc := h.run("pw-reboot-required.sh", append([]string{"PW_KERNEL_RELEASE=" + rel, "PW_VIRT_CONTAINER=", "PW_REBOOT_REQUIRED_FILE=" + none, "PW_ZYPP_NEEDREBOOT=" + none}, extra...)...)
		if rc != 0 {
			t.Fatalf("rc=%d", rc)
		}
		return strings.TrimSpace(out)
	}
	for _, c := range []struct{ name, kern, rel, want string }{
		{"rhel current", kernRHEL, "5.14.0-362.8.1.el9_3.x86_64", "0"},
		{"rhel newer installed", kernRHEL + "kernel-core 5.14.0-427.13.1.el9_4 x86_64\n", "5.14.0-362.8.1.el9_3.x86_64", "1"},
		{"rhel running is the newest of two", kernRHEL + "kernel-core 5.14.0-284.el9 x86_64\n", "5.14.0-362.8.1.el9_3.x86_64", "0"},
		{"rhel running kernel not installed", kernRHEL, "5.14.0-100.el9.x86_64", "1"},
		{"suse running is not the newest", kernSUSE, "5.14.21-150500.55.39-default", "1"},
		{"suse current", kernSUSE, "5.14.21-150500.55.44-default", "0"},
		{"suse running not installed", kernSUSE, "5.14.21-150500.55.12-default", "1"},
		{"no kernel package at all", "bash 5 x86_64\n", "5.14.0-1.x86_64", "1"},
	} {
		if got := run(c.kern, c.rel); got != c.want {
			t.Errorf("%s: %s want %s", c.name, got, c.want)
		}
	}
	// zypper asks for a reboot
	nr := filepath.Join(t.TempDir(), "needreboot")
	writeFile(t, nr, "glibc\n", 0o644)
	if got := run(kernSUSE, "5.14.21-150500.55.44-default", "PW_ZYPP_NEEDREBOOT="+nr); got != "1" {
		t.Errorf("needreboot: %s", got)
	}
	// rpm fails: unsure means 1
	h.tool("rpm", "exit 1")
	out, _, rc := h.run("pw-reboot-required.sh", "PW_KERNEL_RELEASE=5.14.0-1.x86_64", "PW_VIRT_CONTAINER=", "PW_REBOOT_REQUIRED_FILE="+none, "PW_ZYPP_NEEDREBOOT="+none)
	if rc != 0 || strings.TrimSpace(out) != "1" {
		t.Errorf("failing rpm: rc=%d %q", rc, out)
	}
}

func TestScriptUnmanagedFilesRpm(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("permission checks need an unprivileged user")
	}
	h := newRPMHost(t)
	root := t.TempDir()
	for _, d := range []string{"opt/owned-app/bin", "opt/stray-app/bin", "usr/local/bin"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "opt/owned-app/bin/x"), "x", 0o644)
	writeFile(t, filepath.Join(root, "opt/stray-app/bin/x"), "x", 0o644)
	writeFile(t, filepath.Join(root, "usr/local/bin/tool"), "x", 0o755)
	// fake rpm: owns /opt/owned-app only; "-qa" works (the database is readable)
	h.tool("rpm", `case "$1" in
  -qa) exit 0 ;;
  -qf) [ "$3" = /opt/owned-app ] && { echo owner; exit 0; }; echo "file $3 is not owned by any package"; exit 1 ;;
esac
exit 2`)
	out, errs, rc := h.run("pw-unmanaged-files.sh", "PW_ROOT="+root)
	if rc != 0 {
		t.Fatalf("rc=%d err=%q out=%q", rc, errs, out)
	}
	r, err := ParseUnmanagedFiles(out)
	if err != nil || len(r.Items) != 2 || r.Rejected != 0 {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	for _, p := range r.Items {
		if p == "/opt/owned-app" {
			t.Errorf("owned path listed: %v", r.Items)
		}
	}
	// an unreadable rpm database fails the run (never an empty clean list)
	h.tool("rpm", "exit 1")
	if out, _, rc = h.run("pw-unmanaged-files.sh", "PW_ROOT="+root); rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("unreadable database: rc=%d %q", rc, out)
	}
	// neither dpkg-query nor rpm
	if out, _, rc = newRPMHost(t).run("pw-unmanaged-files.sh", "PW_ROOT="+root); rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("no package manager: rc=%d %q", rc, out)
	}
}
