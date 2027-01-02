package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// runKmodScript runs lab/agent/pw-kmod.sh on a fake host and parses its output.
func runKmodScript(t *testing.T, modinfo bool) KmodScan {
	t.Helper()
	k, _ := runKmodScriptEnv(t, modinfo, nil, "")
	return k
}

// runKmodScriptEnv is runKmodScript with extra environment and a different /proc/modules text ("" = the
// default four modules). It also returns how many times the fake modinfo ran.
func runKmodScriptEnv(t *testing.T, modinfo bool, extra []string, modules string) (KmodScan, int) {
	t.Helper()
	for _, b := range []string{"bash", "awk", "head"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	d := t.TempDir()
	if modules == "" {
		modules = "ext4 1 1 - Live 0x0\nnvidia 100 3 - Live 0x0 (POE)\nvendornic 10 0 - Live 0x0 (OE)\nzfs 10 0 - Live 0x0 (OE)\n"
	}
	writeFile(t, filepath.Join(d, "modules"), modules, 0o644)
	writeFile(t, filepath.Join(d, "sys/vendornic/version"), "1.2\n", 0o644)
	writeFile(t, filepath.Join(d, "bin/modinfo"), `#!/bin/bash
echo x >>"`+filepath.Join(d, "modinfo.calls")+`"
[ "$1" = -- ] && shift
for n in "$@"; do
 v=""
 case "$n" in
  ext4) f=/lib/modules/6/kernel/fs/ext4/ext4.ko ;;
  nvidia) f=/lib/modules/6/updates/dkms/nvidia.ko; v=535.54.03 ;;
  zfs) f=/lib/modules/6/updates/dkms/zfs.ko; v=2.1.11 ;;
  mod*) f=/lib/modules/6/kernel/x/$n.ko ;;
  *) echo "modinfo: ERROR: Module $n not found." >&2; continue ;;
 esac
 printf 'filename:       %s\nversion:        %s\nsrcversion:     ABC\nvermagic:       6 SMP\n' "$f" "$v"
done
`, 0o755)
	writeFile(t, filepath.Join(d, "bin/dpkg"), `#!/bin/bash
echo x >>"`+filepath.Join(d, "dpkg.calls")+`"
[ "$1" = -S ] && shift
[ "$1" = -- ] && shift
rc=1
for p in "$@"; do
 if [ "$p" = /lib/modules/6/updates/dkms/zfs.ko ]; then echo "zfs-dkms: $p"; rc=0; else echo "dpkg-query: no path found matching pattern $p" >&2; fi
done
exit $rc
`, 0o755)
	writeFile(t, filepath.Join(d, "bin/dkms"), "#!/bin/bash\necho 'nvidia/535.54.03, 6, x86_64: installed'\n", 0o755)
	if err := os.MkdirAll(filepath.Join(d, "net/eno1/device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(d, "drv/vendornic"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(d, "drv/vendornic"), filepath.Join(d, "net/eno1/device/driver")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(d, "net/lo/address"), "x\n", 0o644) // no device: skipped
	env := append(os.Environ(), "PW_KMOD_PROC="+filepath.Join(d, "modules"), "PW_KMOD_SYS_DIR="+filepath.Join(d, "sys"),
		"PW_KMOD_DKMS="+filepath.Join(d, "bin/dkms"), "PW_KMOD_DPKG="+filepath.Join(d, "bin/dpkg"), "PW_KMOD_RPM=none",
		"PW_KMOD_NET_DIR="+filepath.Join(d, "net"), "PW_KMOD_DETECT=none", "PW_KMOD_CONTAINER_FILE="+filepath.Join(d, "none-container"))
	if modinfo {
		env = append(env, "PW_KMOD_MODINFO="+filepath.Join(d, "bin/modinfo"))
	} else {
		env = append(env, "PW_KMOD_MODINFO=none")
	}
	cmd := exec.Command("bash", "../../lab/agent/pw-kmod.sh")
	cmd.Env = append(env, extra...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("script: %v", err)
	}
	k, err := ParseKmod(string(out))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, out)
	}
	calls := 0
	if b, err := os.ReadFile(filepath.Join(d, "modinfo.calls")); err == nil {
		calls = strings.Count(string(b), "x")
	}
	return k, calls
}

func TestKmodScriptWithModinfo(t *testing.T) {
	k := runKmodScript(t, true)
	got := map[string]KmodModule{}
	for _, m := range k.Modules {
		got[m.Name] = m
	}
	if len(got) != 4 || got["ext4"].OutOfTree {
		t.Fatalf("modules %+v", k.Modules)
	}
	if n := got["nvidia"]; !n.OutOfTree || n.Version != "535.54.03" || !strings.Contains(n.Path, "updates/dkms") || n.Taint != "POE" {
		t.Errorf("nvidia %+v", n)
	}
	if z := got["zfs"]; z.Owner != "zfs-dkms" || z.OutOfTree {
		t.Errorf("zfs is owned by a package: %+v", z)
	}
	// An unowned vendor module with the O flag but no file in modinfo is still out-of-tree.
	if v := got["vendornic"]; !v.OutOfTree || v.Version != "1.2" {
		t.Errorf("vendornic %+v", v)
	}
	if len(k.DKMS) != 1 || k.DKMS[0].Name != "nvidia" || len(k.NICs) != 1 || k.NICs[0].Driver != "vendornic" {
		t.Errorf("dkms %+v nics %+v", k.DKMS, k.NICs)
	}
}

func TestKmodScriptWithoutModinfo(t *testing.T) {
	k := runKmodScript(t, false)
	n := 0
	for _, m := range k.Modules {
		if m.OutOfTree {
			n++
		}
		if m.Path != "" {
			t.Errorf("path without modinfo: %+v", m)
		}
	}
	if n != 3 || len(k.Errors) == 0 || !strings.Contains(k.Errors[0], "modinfo") {
		t.Errorf("out-of-tree %d errors %v", n, k.Errors)
	}
}

// Many modules: modinfo runs once for all of them, not once per module (the fork cost made the item
// time out on hosts that load hundreds of modules), and the script stays fast.
func TestKmodScriptFewModinfoCalls(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 300; i++ {
		taint := ""
		if i%50 == 0 {
			taint = " (OE)"
		}
		sb.WriteString("mod" + strconv.Itoa(i) + " 1 0 - Live 0x0" + taint + "\n")
	}
	begin := time.Now()
	k, calls := runKmodScriptEnv(t, true, nil, sb.String())
	if el := time.Since(begin); el > 5*time.Second {
		t.Errorf("script took %v for 300 modules", el)
	}
	if len(k.Modules) != 300 || calls != 1 {
		t.Fatalf("modules %d, modinfo calls %d, want 300 and 1", len(k.Modules), calls)
	}
	if m := k.Modules[7]; m.Name != "mod7" || m.Path != "/lib/modules/6/kernel/x/mod7.ko" || m.Version != "" || m.SrcVersion != "ABC" {
		t.Errorf("mod7 %+v", m)
	}
	// O/E modules below kernel/ with no owner are still candidates only by taint: out-of-tree.
	if !k.Modules[50].OutOfTree || k.Modules[51].OutOfTree {
		t.Errorf("out-of-tree flags %+v %+v", k.Modules[50], k.Modules[51])
	}
	if len(k.Errors) != 0 {
		t.Errorf("errors %v", k.Errors)
	}
}

// A system container reports its container type and does not look the host kernel modules up again.
func TestKmodScriptContainer(t *testing.T) {
	d := t.TempDir()
	fake := filepath.Join(d, "detect")
	writeFile(t, fake, "#!/bin/bash\n[ \"$1\" = -c ] && echo lxc || echo none\n", 0o755)
	k, calls := runKmodScriptEnv(t, true, []string{"PW_KMOD_DETECT=" + fake}, "")
	if k.Container != "lxc" || calls != 0 || len(k.Modules) != 4 {
		t.Fatalf("container %q modinfo calls %d modules %d", k.Container, calls, len(k.Modules))
	}
	// The container type also comes from /run/systemd/container when systemd-detect-virt is missing.
	cf := filepath.Join(d, "container")
	writeFile(t, cf, "lxc\n", 0o644)
	k, _ = runKmodScriptEnv(t, true, []string{"PW_KMOD_CONTAINER_FILE=" + cf}, "")
	if k.Container != "lxc" {
		t.Errorf("container from file: %q", k.Container)
	}
	// A host that is not a container does the full scan.
	writeFile(t, fake, "#!/bin/bash\necho none; exit 1\n", 0o755)
	k, calls = runKmodScriptEnv(t, true, []string{"PW_KMOD_DETECT=" + fake}, "")
	if k.Container != "" || calls != 1 {
		t.Errorf("host: container %q modinfo calls %d", k.Container, calls)
	}
	// An application container is not a system container: the strict full scan stays.
	writeFile(t, fake, "#!/bin/bash\necho docker\n", 0o755)
	k, calls = runKmodScriptEnv(t, true, []string{"PW_KMOD_DETECT=" + fake}, "")
	if k.Container != "docker" || calls != 1 {
		t.Errorf("docker: container %q modinfo calls %d", k.Container, calls)
	}
}

// When the total time is used up the script still ends and says so.
func TestKmodScriptBudget(t *testing.T) {
	d := t.TempDir()
	slow := filepath.Join(d, "modinfo")
	writeFile(t, slow, "#!/bin/bash\nsleep 5\n", 0o755)
	begin := time.Now()
	k, _ := runKmodScriptEnv(t, true, []string{"PW_KMOD_MODINFO=" + slow, "PW_KMOD_TOTAL=1"}, "")
	if time.Since(begin) > 4*time.Second {
		t.Errorf("script ignored its time limit")
	}
	found := false
	for _, e := range k.Errors {
		if strings.Contains(e, "modinfo") {
			found = true
		}
	}
	if !found || len(k.Modules) != 4 {
		t.Errorf("errors %v modules %d", k.Errors, len(k.Modules))
	}
}
