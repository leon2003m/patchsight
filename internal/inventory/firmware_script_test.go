package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fwFixture is a fake host: DMI files, a fake NIC and NVMe tree, and fake tools that print the
// output of the real ones. The script reads it through the PW_FW_* hooks.
type fwFixture struct {
	dir string
	env []string
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func newFwFixture(t *testing.T) *fwFixture {
	t.Helper()
	for _, b := range []string{"bash", "timeout", "jq", "sed", "tr", "cut"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skipf("%s not installed", b)
		}
	}
	d := t.TempDir()
	f := &fwFixture{dir: d}
	dmi := filepath.Join(d, "dmi")
	for k, v := range map[string]string{
		"bios_vendor": "Dell Inc.", "bios_version": "2.18.1", "bios_date": "04/12/2023", "sys_vendor": "Dell Inc.",
		"product_name": "PowerEdge R740", "board_vendor": "Dell Inc.", "board_name": "0JM6W7",
		"product_serial": "SECRETSERIAL",
	} {
		writeFile(t, filepath.Join(dmi, k), v+"\n", 0o644)
	}
	writeFile(t, filepath.Join(d, "ipmi0"), "", 0o644)
	writeFile(t, filepath.Join(d, "bin/ipmitool"), "#!/bin/bash\ncat <<'X'\nDevice ID                 : 32\nFirmware Revision         : 7.00\nManufacturer Name         : DELL Inc\nProduct ID                : 256 (0x0100)\nX\n", 0o755)
	writeFile(t, filepath.Join(d, "bin/ethtool"), "#!/bin/bash\n[ \"$1\" = -i ] || exit 2\ncase \"$2\" in\n eno1) printf 'driver: bnxt_en\\nversion: 6.1\\nfirmware-version: 214.0.253.1\\nbus-info: 0000:19:00.0\\n' ;;\n eno2) printf 'driver: e1000e\\nfirmware-version: \\n' ;;\n *) exit 1 ;;\nesac\n", 0o755)
	writeFile(t, filepath.Join(d, "net/eno1/device/vendor"), "0x14e4\n", 0o644)
	writeFile(t, filepath.Join(d, "net/eno2/device/vendor"), "0x8086\n", 0o644)
	writeFile(t, filepath.Join(d, "net/br0/address"), "x\n", 0o644) // virtual: no device link
	writeFile(t, filepath.Join(d, "nvme/nvme0/model"), "Dell Express Flash\n", 0o644)
	writeFile(t, filepath.Join(d, "nvme/nvme0/firmware_rev"), "1.2.3 \n", 0o644)
	writeFile(t, filepath.Join(d, "nvme/nvme0/device/vendor"), "0x144d\n", 0o644)
	writeFile(t, filepath.Join(d, "block/sda/removable"), "0\n", 0o644)
	writeFile(t, filepath.Join(d, "block/sdb/removable"), "1\n", 0o644)
	writeFile(t, filepath.Join(d, "bin/smartctl"), "#!/bin/bash\nprintf 'Model Family: x\\nDevice Model:     ST4000NM\\nSerial Number:    SERIAL123\\nFirmware Version: SN05\\n'\n", 0o755)
	writeFile(t, filepath.Join(d, "bin/fwupdmgr"), `#!/bin/bash
cat <<'X'
{"Devices":[{"Name":"System Firmware","DeviceId":"4b11e720","Vendor":"Dell","Version":"2.18.1","Guid":["6735509b-0c5c-565c-96aa-dbfb4e777893"]},
{"Name":"No version","DeviceId":"aa11","Version":""},{"Name":"Tab\tName","DeviceId":"bb22","Vendor":"","Version":"9"}]}
X
`, 0o755)
	writeFile(t, filepath.Join(d, "bin/detect"), "#!/bin/bash\necho none\nexit 1\n", 0o755)
	f.env = []string{
		"PW_FW_DETECT_VIRT=" + filepath.Join(d, "bin/detect"), "PW_FW_DMI_DIR=" + dmi, "PW_FW_DMIDECODE=none",
		"PW_FW_IPMITOOL=" + filepath.Join(d, "bin/ipmitool"), "PW_FW_IPMI_DEV=" + filepath.Join(d, "ipmi0"),
		"PW_FW_FWUPDMGR=" + filepath.Join(d, "bin/fwupdmgr"), "PW_FW_ETHTOOL=" + filepath.Join(d, "bin/ethtool"),
		"PW_FW_NET_DIR=" + filepath.Join(d, "net"), "PW_FW_NVME_DIR=" + filepath.Join(d, "nvme"),
		"PW_FW_BLOCK_DIR=" + filepath.Join(d, "block"), "PW_FW_SMARTCTL=" + filepath.Join(d, "bin/smartctl"),
	}
	return f
}

// run starts the real script with the fixture plus extra env settings and returns the output file text.
func (f *fwFixture) run(t *testing.T, extra ...string) string {
	t.Helper()
	script, err := filepath.Abs("../../lab/agent/pw-firmware-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(f.dir, "out", "firmware.json")
	cmd := exec.Command("bash", script, out)
	cmd.Env = append(append(os.Environ(), f.env...), extra...)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func findFw(f FirmwareScan, kind, id string) *FirmwareItem {
	for i := range f.Items {
		if f.Items[i].Kind == kind && f.Items[i].ID == id {
			return &f.Items[i]
		}
	}
	return nil
}

func TestFirmwareScriptPhysicalHost(t *testing.T) {
	fx := newFwFixture(t)
	txt := fx.run(t)
	if strings.Contains(txt, "SECRETSERIAL") || strings.Contains(txt, "SERIAL123") {
		t.Fatal("a serial number is in the output")
	}
	f, err := ParseFirmware(txt)
	if err != nil {
		t.Fatalf("parser: %v\n%s", err, txt)
	}
	if f.Virtual != "" || f.System.Product != "PowerEdge R740" {
		t.Errorf("system %+v virtual %q", f.System, f.Virtual)
	}
	bios := findFw(f, "bios", "bios")
	if bios == nil || bios.Version != "2.18.1" || bios.Date != "2023-04-12" || bios.Vendor != "Dell Inc." || bios.Model != "PowerEdge R740" {
		t.Errorf("bios %+v", bios)
	}
	if b := findFw(f, "bmc", "bmc"); b == nil || b.Version != "7.00" || b.Vendor != "DELL Inc" {
		t.Errorf("bmc %+v", b)
	}
	if n := findFw(f, "nic", "eno1"); n == nil || n.Version != "214.0.253.1" || n.Model != "bnxt_en" || n.Vendor != "pci:14e4" {
		t.Errorf("nic %+v", n)
	}
	if findFw(f, "nic", "eno2") != nil || findFw(f, "nic", "br0") != nil {
		t.Error("NIC without firmware version or virtual interface listed")
	}
	if d := findFw(f, "disk", "nvme0"); d == nil || d.Version != "1.2.3" || d.Model != "Dell Express Flash" || d.Vendor != "pci:144d" {
		t.Errorf("nvme %+v", d)
	}
	if d := findFw(f, "disk", "sda"); d == nil || d.Version != "SN05" || d.Model != "ST4000NM" {
		t.Errorf("sda %+v", d)
	}
	if findFw(f, "disk", "sdb") != nil {
		t.Error("removable disk listed")
	}
	if w := findFw(f, "fwupd", "4b11e720"); w == nil || w.Version != "2.18.1" || len(w.GUIDs) != 1 {
		t.Errorf("fwupd %+v", w)
	}
	if findFw(f, "fwupd", "aa11") != nil {
		t.Error("fwupd device without version listed")
	}
	if w := findFw(f, "fwupd", "bb22"); w == nil || w.Vendor != "" || w.Version != "9" {
		t.Errorf("fwupd empty vendor %+v", w)
	}
	if len(f.Errors) != 0 {
		t.Errorf("errors %v", f.Errors)
	}
}

func TestFirmwareScriptVirtualHostReportsOnlyThat(t *testing.T) {
	fx := newFwFixture(t)
	writeFile(t, filepath.Join(fx.dir, "bin/detect"), "#!/bin/bash\necho kvm\n", 0o755)
	f, err := ParseFirmware(fx.run(t))
	if err != nil {
		t.Fatal(err)
	}
	if f.Virtual != "kvm" || len(f.Items) != 0 || len(f.Errors) != 0 {
		t.Errorf("%+v", f)
	}
}

func TestFirmwareScriptMissingToolsAreErrorsNotFailures(t *testing.T) {
	fx := newFwFixture(t)
	txt := fx.run(t, "PW_FW_IPMITOOL=none", "PW_FW_FWUPDMGR=none", "PW_FW_ETHTOOL=none", "PW_FW_SMARTCTL=none", "PW_FW_DETECT_VIRT=none")
	f, err := ParseFirmware(txt)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.Errors, "|")
	for _, want := range []string{"virt:", "bmc:", "nic: ethtool not installed", "disk: smartctl not installed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("error %q missing in %q", want, joined)
		}
	}
	if findFw(f, "bios", "bios") == nil || findFw(f, "disk", "nvme0") == nil {
		t.Error("what can be read must still be listed")
	}
}

func TestFirmwareScriptFailingToolsAndNoDMI(t *testing.T) {
	fx := newFwFixture(t)
	writeFile(t, filepath.Join(fx.dir, "bin/ipmitool"), "#!/bin/bash\nexit 1\n", 0o755)
	writeFile(t, filepath.Join(fx.dir, "bin/fwupdmgr"), "#!/bin/bash\nexit 1\n", 0o755)
	writeFile(t, filepath.Join(fx.dir, "bin/smartctl"), "#!/bin/bash\nexit 1\n", 0o755)
	txt := fx.run(t, "PW_FW_DMI_DIR="+filepath.Join(fx.dir, "nodmi"))
	f, err := ParseFirmware(txt)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(f.Errors, "|")
	for _, want := range []string{"bios: no BIOS version", "bmc: ipmitool mc info failed", "fwupd: fwupdmgr get-devices failed", "disk: smartctl -i /dev/sda failed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("error %q missing in %q", want, joined)
		}
	}
	if findFw(f, "bios", "bios") != nil {
		t.Error("BIOS listed without a version")
	}
}

func TestFirmwareScriptDmidecodeFallbackAndLimit(t *testing.T) {
	fx := newFwFixture(t)
	writeFile(t, filepath.Join(fx.dir, "bin/dmidecode"), "#!/bin/bash\ncase \"$2\" in bios-version) echo 'U30 v2.50';; bios-vendor) echo HPE;; system-product-name) echo 'ProLiant DL380';; bios-release-date) echo 01/02/2022;; esac\n", 0o755)
	txt := fx.run(t, "PW_FW_DMI_DIR="+filepath.Join(fx.dir, "nodmi"), "PW_FW_DMIDECODE="+filepath.Join(fx.dir, "bin/dmidecode"), "PW_FW_MAX_ITEMS=2")
	f, err := ParseFirmware(txt)
	if err != nil {
		t.Fatal(err)
	}
	if b := findFw(f, "bios", "bios"); b == nil || b.Version != "U30 v2.50" || b.Vendor != "HPE" || b.Date != "2022-01-02" {
		t.Errorf("bios %+v", b)
	}
	if len(f.Items) != 2 || !strings.Contains(strings.Join(f.Errors, "|"), "limit of 2") {
		t.Errorf("limit: %d items, errors %v", len(f.Items), f.Errors)
	}
}

// fileTime is now plus the given hours.
func fileTime(hours int) time.Time { return time.Now().Add(time.Duration(hours) * time.Hour) }

// pw-firmware.sh cats the file only while it is younger than 3 days.
func TestFirmwareUserParameterAge(t *testing.T) {
	script, _ := filepath.Abs("../../lab/agent/pw-firmware.sh")
	file := filepath.Join(t.TempDir(), "firmware.json")
	run := func() (string, error) {
		cmd := exec.Command("bash", script)
		cmd.Env = append(os.Environ(), "PW_FIRMWARE_FILE="+file)
		b, err := cmd.Output()
		return string(b), err
	}
	if _, err := run(); err == nil {
		t.Error("missing file accepted")
	}
	writeFile(t, file, goodFirmware, 0o644)
	if out, err := run(); err != nil || out != goodFirmware {
		t.Errorf("fresh file: %v %q", err, out)
	}
	old := filepath.Join(filepath.Dir(file), "old.json")
	writeFile(t, old, goodFirmware, 0o644)
	if err := os.Chtimes(old, fileTime(-4*24), fileTime(-4*24)); err != nil {
		t.Fatal(err)
	}
	file = old
	if out, err := run(); err == nil {
		t.Errorf("old file accepted: %q", out)
	}
}

// A sleeping disk is not woken: smartctl runs with -n standby, and the kernel copy of the firmware is used.
func TestFirmwareScriptStandbyDisk(t *testing.T) {
	fx := newFwFixture(t)
	writeFile(t, filepath.Join(fx.dir, "bin/smartctl"), "#!/bin/bash\n[ \"$1 $2\" = \"-n standby\" ] || { echo woke; exit 9; }\necho 'Device is in STANDBY mode, exit(2)'\nexit 2\n", 0o755)
	writeFile(t, filepath.Join(fx.dir, "block/sda/device/model"), "ST4000NM\n", 0o644)
	writeFile(t, filepath.Join(fx.dir, "block/sda/device/rev"), "SN05\n", 0o644)
	f, err := ParseFirmware(fx.run(t))
	if err != nil {
		t.Fatal(err)
	}
	d := findFw(f, "disk", "sda")
	if d == nil || d.Version != "SN05" || d.Model != "ST4000NM" {
		t.Fatalf("standby disk: %+v", d)
	}
}
