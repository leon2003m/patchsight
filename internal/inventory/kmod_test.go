package inventory

import (
	"errors"
	"strings"
	"testing"
)

const goodKmod = `#pw-v1 kmod
{"format":1,"generated":"2026-12-09T03:00:00Z","modules":[` +
	`{"name":"ext4","version":"","srcversion":"A1","vermagic":"6.1.0-18-amd64 SMP","path":"/lib/modules/6.1.0-18-amd64/kernel/fs/ext4/ext4.ko","taint":"","owner":""},` +
	`{"name":"nvidia","version":"535.54.03","srcversion":"B2","vermagic":"6.1.0-18-amd64 SMP","path":"/lib/modules/6.1.0-18-amd64/updates/dkms/nvidia.ko","taint":"POE","owner":""},` +
	`{"name":"vendornic","version":"1.2","srcversion":"C3","vermagic":"6.1.0-18-amd64 SMP","path":"/lib/modules/6.1.0-18-amd64/kernel/drivers/net/vendornic.ko","taint":"OE","owner":""},` +
	`{"name":"zfs","version":"2.1.11","srcversion":"D4","vermagic":"6.1.0-18-amd64 SMP","path":"/lib/modules/6.1.0-18-amd64/updates/dkms/zfs.ko","taint":"OE","owner":"zfs-dkms"},` +
	`{"name":"nomodinfo","version":"","srcversion":"","vermagic":"","path":"","taint":"","owner":""}` +
	`],"dkms":["nvidia/535.54.03, 6.1.0-18-amd64, x86_64: installed","virtualbox, 7.0.8, 6.1.0-18-amd64, x86_64: built","zfs/2.1.11: added","junk line"],` +
	`"nics":[{"iface":"eno1","driver":"vendornic","version":"1.2"}],"errors":["modinfo not found: x"]}
`

func TestParseKmodGood(t *testing.T) {
	k, err := ParseKmod(goodKmod)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"ext4": false, "nvidia": true, "vendornic": true, "zfs": false, "nomodinfo": false}
	for _, m := range k.Modules {
		if m.OutOfTree != want[m.Name] {
			t.Errorf("%s: out-of-tree %v, want %v", m.Name, m.OutOfTree, want[m.Name])
		}
	}
	if len(k.DKMS) != 3 || k.DKMS[0] != (KmodDKMS{"nvidia", "535.54.03", "6.1.0-18-amd64", "x86_64", "installed"}) ||
		k.DKMS[1].Name != "virtualbox" || k.DKMS[1].Version != "7.0.8" || k.DKMS[1].State != "built" ||
		k.DKMS[2] != (KmodDKMS{Name: "zfs", Version: "2.1.11", State: "added"}) {
		t.Errorf("dkms %+v", k.DKMS)
	}
	if len(k.NICs) != 1 || k.NICs[0].Driver != "vendornic" || len(k.Errors) != 1 {
		t.Errorf("nics/errors %+v", k)
	}
	if _, err := ParseKmod(wrap(t, goodKmod)); err != nil {
		t.Errorf("compressed: %v", err)
	}
}

func TestParseKmodMissingModinfo(t *testing.T) {
	// Without modinfo only the taint flag tells: the O/E module stays out-of-tree, the rest is not flagged.
	in := `#pw-v1 kmod
{"format":1,"generated":"2026-12-09T03:00:00Z","modules":[{"name":"v4l2loopback","version":"0.15.0","srcversion":"X","vermagic":"","path":"","taint":"OE","owner":""},{"name":"ext4","version":"","srcversion":"","vermagic":"","path":"","taint":"","owner":""}],"dkms":[],"nics":[],"errors":["modinfo not found"]}`
	k, err := ParseKmod(in)
	if err != nil || !k.Modules[0].OutOfTree || k.Modules[1].OutOfTree {
		t.Fatalf("%+v %v", k, err)
	}
}

func TestParseKmodRejects(t *testing.T) {
	doc := func(mods string) string {
		return "#pw-v1 kmod\n" + `{"format":1,"generated":"2026-12-09T03:00:00Z","modules":[` + mods + `],"dkms":[],"nics":[],"errors":[]}`
	}
	mod := func(name, taint string) string {
		return `{"name":"` + name + `","version":"","srcversion":"","vermagic":"","path":"","taint":"` + taint + `","owner":""}`
	}
	for name, in := range map[string]string{
		"no header":    strings.TrimPrefix(goodKmod, "#pw-v1 kmod\n"),
		"wrong header": strings.Replace(goodKmod, "kmod", "firmware", 1),
		"not json":     "#pw-v1 kmod\nnope",
		"bad time":     strings.Replace(goodKmod, "2026-12-09T03:00:00Z", "today", 1),
		"bad name":     doc(mod("../x", "")),
		"empty name":   doc(mod("", "")),
		"bad taint":    doc(mod("a", "o;x")),
		"duplicate":    doc(mod("a", "") + "," + mod("a", "")),
	} {
		if _, err := ParseKmod(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseKmod(strings.Replace(goodKmod, `"format":1`, `"format":2`, 1)); !errors.Is(err, ErrKmodFormat) {
		t.Errorf("format 2: %v", err)
	}
	var many []string
	for i := 0; i <= MaxKmodModules; i++ {
		many = append(many, mod("m"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+strings.Repeat("b", i/26), ""))
	}
	if _, err := ParseKmod(doc(strings.Join(many, ","))); !errors.Is(err, ErrTooManyRows) {
		t.Errorf("too many: %v", err)
	}
}

func TestModuleOutOfTree(t *testing.T) {
	for _, c := range []struct {
		taint, path, owner string
		want               bool
	}{
		{"", "/lib/modules/6/kernel/fs/x.ko", "", false},
		{"", "/lib/modules/6/updates/dkms/x.ko.zst", "", true},
		{"", "/lib/modules/6/extra/x.ko", "", true},
		{"O", "/lib/modules/6/kernel/x.ko", "", true},
		{"E", "", "", true},
		{"OE", "/lib/modules/6/updates/x.ko", "vendor-drv", false},
		{"", "", "", false},
	} {
		if got := ModuleOutOfTree(c.taint, c.path, c.owner); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestParseKmodContainer(t *testing.T) {
	doc := func(c string) string {
		return "#pw-v1 kmod\n" + `{"format":1,"generated":"2026-12-09T03:00:00Z","container":` + c + `,"modules":[],"dkms":[],"nics":[],"errors":[]}`
	}
	for in, want := range map[string]string{`"lxc"`: "lxc", `"docker"`: "docker", `""`: "", `"bogus"`: "", `"lxc\u0001"`: "", `null`: ""} {
		k, err := ParseKmod(doc(in))
		if err != nil || k.Container != want {
			t.Errorf("%s: container %q err %v, want %q", in, k.Container, err, want)
		}
	}
	// An old agent has no field.
	if k, err := ParseKmod(goodKmod); err != nil || k.Container != "" {
		t.Errorf("old payload: %q %v", k.Container, err)
	}
}
