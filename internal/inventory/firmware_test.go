package inventory

import (
	"errors"
	"strings"
	"testing"
)

// goodFirmware is a small item as pw-firmware-scan.sh writes it.
const goodFirmware = `#pw-v1 firmware
{"format":1,"generated":"2026-12-06T03:00:00Z","virtual":"","system":{"vendor":"Dell Inc.","product":"PowerEdge R740","board_vendor":"Dell Inc.","board_name":"0JM6W7"},"items":[{"kind":"bios","id":"bios","name":"System BIOS/UEFI","vendor":"Dell Inc.","model":"PowerEdge R740","version":"2.18.1","date":"2023-04-12","source":"dmi","guids":[]},{"kind":"bmc","id":"bmc","name":"Baseboard management controller","vendor":"DELL Inc","model":"IPMI product id 256","version":"7.00","date":"","source":"ipmitool","guids":[]},{"kind":"nic","id":"eno1","name":"NIC eno1","vendor":"pci:14e4","model":"bnxt_en","version":"214.0.253.1","date":"","source":"ethtool","guids":[]},{"kind":"fwupd","id":"abc123","name":"System Firmware","vendor":"Dell","model":"System Firmware","version":"2.18.1","date":"","source":"fwupd","guids":["6735509b-0c5c-565c-96aa-dbfb4e777893"]}],"errors":["disk: smartctl not installed, SATA/SAS disk firmware not read"]}
`

func TestParseFirmwareGood(t *testing.T) {
	f, err := ParseFirmware(goodFirmware)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Items) != 4 || f.System.Product != "PowerEdge R740" || f.Items[0].Date != "2023-04-12" || f.Items[3].GUIDs[0] == "" ||
		f.GeneratedAt.Format("2006-01-02T15:04:05Z") != "2026-12-06T03:00:00Z" || len(f.Errors) != 1 {
		t.Errorf("parsed %+v", f)
	}
	f2, err := ParseFirmware(wrap(t, goodFirmware))
	if err != nil || len(f2.Items) != 4 {
		t.Fatalf("compressed: %v", err)
	}
	v, err := ParseFirmware("#pw-v1 firmware\n" + `{"format":1,"generated":"2026-12-06T03:00:00Z","virtual":"kvm","system":{},"items":[],"errors":[]}`)
	if err != nil || v.Virtual != "kvm" || len(v.Items) != 0 {
		t.Errorf("virtual: %+v %v", v, err)
	}
}

func TestParseFirmwareRejects(t *testing.T) {
	item := func(kind, id, ver string) string {
		return `{"kind":"` + kind + `","id":"` + id + `","name":"n","vendor":"v","model":"m","version":"` + ver + `","date":"","source":"dmi","guids":[]}`
	}
	doc := func(virt, items string) string {
		return `#pw-v1 firmware` + "\n" + `{"format":1,"generated":"2026-12-06T03:00:00Z","virtual":"` + virt + `","system":{},"items":[` + items + `],"errors":[]}`
	}
	for name, in := range map[string]string{
		"no header":     strings.TrimPrefix(goodFirmware, "#pw-v1 firmware\n"),
		"wrong header":  strings.Replace(goodFirmware, "firmware", "crypto", 1),
		"not json":      "#pw-v1 firmware\nnope",
		"bad time":      strings.Replace(goodFirmware, "2026-12-06T03:00:00Z", "yesterday", 1),
		"unknown kind":  doc("", item("cpu", "x", "1")),
		"bad id":        doc("", item("nic", "../etc", "1")),
		"empty id":      doc("", item("nic", "", "1")),
		"no version":    doc("", item("bios", "bios", "")),
		"blank version": doc("", item("bios", "bios", "   ")),
		"duplicate":     doc("", item("bios", "bios", "1")+","+item("bios", "bios", "2")),
		"virtual+items": doc("kvm", item("bios", "bios", "1")),
		"bad virtual":   doc("KVM;x", ""),
		"bad guid":      strings.Replace(goodFirmware, "6735509b-0c5c-565c-96aa-dbfb4e777893", "zz zz zz zz", 1),
	} {
		if _, err := ParseFirmware(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseFirmware(strings.Replace(goodFirmware, `"format":1`, `"format":2`, 1)); !errors.Is(err, ErrFirmwareFormat) {
		t.Errorf("format 2: %v", err)
	}
	many := strings.Repeat(item("nic", "x", "1")+",", MaxFirmwareItems+1)
	if _, err := ParseFirmware(doc("", strings.TrimSuffix(many, ","))); err == nil {
		t.Error("too many items accepted")
	}
}

func TestParseFirmwareCleansText(t *testing.T) {
	in := strings.Replace(goodFirmware, `"version":"2.18.1","date":"2023-04-12"`, `"version":"  2.18\u0007.1é ","date":"`+strings.Repeat("d", 300)+`"`, 1)
	f, err := ParseFirmware(in)
	if err != nil {
		t.Fatal(err)
	}
	if f.Items[0].Version != "2.18.1" || len(f.Items[0].Date) != maxFirmwareText {
		t.Errorf("version %q date len %d", f.Items[0].Version, len(f.Items[0].Date))
	}
}
