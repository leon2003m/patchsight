package inventory

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const rockyRpm = "#pw-v1 rpm\n" +
	"openssl-libs\t1\t3.0.7\t24.el9\tx86_64\topenssl-3.0.7-24.el9.src.rpm\n" +
	"bash\t\t5.1.8\t6.el9_1\tx86_64\tbash-5.1.8-6.el9_1.src.rpm\n" +
	"libstdc++\t(none)\t11.4.1\t3.el9\tx86_64\tgcc-11.4.1-3.el9.src.rpm\n" +
	"tzdata\t0\t2024a\t1.el9\tnoarch\ttzdata-2024a-1.el9.src.rpm\n" +
	"gpg-pubkey\t(none)\t350d275d\t6237635f\t(none)\t(none)\n" +
	"openssl-1_1\t\t1.1.1d\t11.3.1\tx86_64\t(none)\n" +
	"python3-perf\t\t5.14.0\t362.8.1.el9_3\tx86_64\tkernel-5.14.0-362.8.1.el9_3.src.rpm\n"

func TestParseRpm(t *testing.T) {
	r, err := ParseRpm(rockyRpm)
	if err != nil {
		t.Fatal(err)
	}
	if r.Rejected != 0 || len(r.Items) != 6 {
		t.Fatalf("rejected=%d items=%+v", r.Rejected, r.Items)
	}
	want := []Package{
		{"openssl-libs", "1:3.0.7-24.el9", "x86_64", "openssl", "1:3.0.7-24.el9"},
		{"bash", "5.1.8-6.el9_1", "x86_64", "bash", "5.1.8-6.el9_1"},
		{"libstdc++", "11.4.1-3.el9", "x86_64", "gcc", "11.4.1-3.el9"},
		{"tzdata", "2024a-1.el9", "noarch", "tzdata", "2024a-1.el9"},
		{"openssl-1_1", "1.1.1d-11.3.1", "x86_64", "", ""},
		{"python3-perf", "5.14.0-362.8.1.el9_3", "x86_64", "kernel", "5.14.0-362.8.1.el9_3"},
	}
	for i, w := range want {
		if r.Items[i] != w {
			t.Errorf("row %d: got %+v want %+v", i, r.Items[i], w)
		}
	}
}

func TestParseRpmEdgeCases(t *testing.T) {
	big := strings.Repeat("9", 300)
	bad := []string{
		"a\t1\t1.0\t1\tx86_64\tnot-a-source-rpm",                  // source is no .src.rpm
		"a\t1\t1.0\t1\tx86_64\tx.src.rpm",                         // source without version and release
		"-a\t1\t1.0\t1\tx86_64\ta-1.0-1.src.rpm",                  // name starts with "-"
		"a\tx\t1.0\t1\tx86_64\ta-1.0-1.src.rpm",                   // epoch is not a number
		"a\t1234567890\t1.0\t1\tx86_64\ta-1.0-1.src.rpm",          // epoch too long
		"a\t1\t1.0-2\t1\tx86_64\ta-1.0-1.src.rpm",                 // hyphen in version
		"a\t1\t1:0\t1\tx86_64\ta-1.0-1.src.rpm",                   // colon in version
		"a\t1\t\t1\tx86_64\ta-1.0-1.src.rpm",                      // empty version
		"a\t1\t1.0\t\tx86_64\ta-1.0-1.src.rpm",                    // empty release
		"a\t1\t1.0\t1\t(none)\ta-1.0-1.src.rpm",                   // arch "(none)"
		"a\t1\t1.0\t1\tx86 64\ta-1.0-1.src.rpm",                   // space in arch
		"a\t1\t" + big + "\t" + big + "\tx86_64\ta-1.0-1.src.rpm", // huge values
		strings.Repeat("a", 300) + "\t1\t1.0\t1\tx86_64\t",        // huge name
		"a\t1\t1.0", // missing fields
		"",          // empty line
		"a\t1\t1.0\t1\tx86_64\ta-1.0-1.src.rpm\textra", // too many fields
		"a\t1\t$(id)\t1\tx86_64\ta-1.0-1.src.rpm",      // shell metacharacters
	}
	for _, line := range bad {
		r, err := ParseRpm("#pw-v1 rpm\n" + line + "\n")
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if len(r.Items) != 0 || r.Rejected != 1 {
			t.Errorf("%q: items=%v rejected=%d", line, r.Items, r.Rejected)
		}
	}
	// Five fields (Zabbix cut the last tab) are an own-source package.
	r, err := ParseRpm("#pw-v1 rpm\nbash\t\t5.1.8\t6.el9\tx86_64")
	if err != nil || r.Rejected != 0 || len(r.Items) != 1 || r.Items[0].SourceName != "" {
		t.Errorf("five fields: %v %+v", err, r)
	}
	// Caret and tilde versions are valid RPM versions.
	r, _ = ParseRpm("#pw-v1 rpm\nfoo\t\t1.0~rc1\t1^20240101git1234.fc40\tnoarch\tfoo-1.0~rc1-1^20240101git1234.fc40.src.rpm\n")
	if len(r.Items) != 1 || r.Items[0].Version != "1.0~rc1-1^20240101git1234.fc40" {
		t.Errorf("caret version: %+v", r)
	}
	// A nosrc package.
	r, _ = ParseRpm("#pw-v1 rpm\nfoo\t\t1.0\t1\tnoarch\tfoo-1.0-1.nosrc.rpm\n")
	if len(r.Items) != 1 || r.Items[0].SourceName != "foo" {
		t.Errorf("nosrc: %+v", r)
	}
}

func TestParseRpmHeaderAndAbsent(t *testing.T) {
	for _, s := range []string{"", "#pw-v1 dpkg\nbash\t1\t1\n", "bash\t1\n", "#pw-v1  rpm\n"} {
		if _, err := ParseRpm(s); !errors.Is(err, ErrBadHeader) {
			t.Errorf("%q: err=%v", s, err)
		}
	}
	r, err := ParseRpm("#pw-v1 rpm\n@absent\n")
	if err != nil || !r.Absent || len(r.Items) != 0 || r.Rejected != 0 {
		t.Errorf("absent: %v %+v", err, r)
	}
	// "@absent" with more rows is not the marker: the row is rejected.
	r, _ = ParseRpm("#pw-v1 rpm\n@absent\nbash\t\t5\t1\tx86_64\t\n")
	if r.Absent || r.Rejected != 1 || len(r.Items) != 1 {
		t.Errorf("absent with rows: %+v", r)
	}
	// The dpkg and update items know the marker too.
	if d, err := ParseDpkg("#pw-v1 dpkg\n@absent\n"); err != nil || !d.Absent {
		t.Errorf("dpkg absent: %v %+v", err, d)
	}
	if u, err := ParseUpgradable("#pw-v1 apt-upgradable\n@absent"); err != nil || !u.Absent {
		t.Errorf("upgradable absent: %v %+v", err, u)
	}
	if o, err := ParseDpkgOrigin("#pw-v1 dpkg-origin\n@absent\n"); err != nil || !o.Absent || o.Known {
		t.Errorf("origin absent: %v %+v", err, o)
	}
	if _, err := ParseRpmOrigin("#pw-v1 rpm-origin\n@absent\nx\n"); !errors.Is(err, ErrBadHeader) {
		t.Errorf("origin absent with rows: %v", err)
	}
}

func TestParseRpmTooMany(t *testing.T) {
	var b strings.Builder
	b.WriteString("#pw-v1 rpm\n")
	for i := 0; i <= MaxLines; i++ {
		b.WriteString("a\t\t1\t1\tnoarch\t\n")
	}
	if _, err := ParseRpm(wrap(t, b.String())); !errors.Is(err, ErrTooManyRows) {
		t.Errorf("err=%v", err)
	}
}

func TestParseRpmCompressed(t *testing.T) {
	// A compressed value goes through the same decode step as every other item.
	wire := wrap(t, rockyRpm)
	r, err := ParseRpm(wire)
	if err != nil || len(r.Items) != 6 {
		t.Fatalf("%v %d", err, len(r.Items))
	}
	if _, err := ParseRpm(GzipPrefix + base64.StdEncoding.EncodeToString([]byte("junk"))); !errors.Is(err, ErrBadEncoding) {
		t.Errorf("err=%v", err)
	}
	if _, err := ParseRpm("#pw-v1 rpm\n" + strings.Repeat("x", TruncatedAtBytes)); !errors.Is(err, ErrTruncated) {
		t.Errorf("err=%v", err)
	}
}

func TestParseRpmUpdates(t *testing.T) {
	in := "#pw-v1 rpm-updates\n" +
		"openssl-libs\t1:3.0.7-24.el9\t1:3.0.7-27.el9_4\tbaseos\n" +
		"kernel-core\t5.14.0-362.8.1.el9_3\t5.14.0-427.13.1.el9_4\trocky-baseos\n" +
		"curl\t8.0.1-1\t8.0.1-2\t\n" +
		"bad name\t1-1\t1-2\tbaseos\n" +
		"x\t1-1\t1-2\tbad repo!\n"
	r, err := ParseRpmUpdates(in)
	if err != nil || len(r.Items) != 3 || r.Rejected != 2 {
		t.Fatalf("%v %+v", err, r)
	}
	if r.Items[0] != (Upgradable{"openssl-libs", "1:3.0.7-24.el9", "1:3.0.7-27.el9_4", "baseos"}) {
		t.Errorf("%+v", r.Items[0])
	}
	// The last line without its trailing tab (Zabbix strips it).
	r, err = ParseRpmUpdates("#pw-v1 rpm-updates\ncurl\t8.0.1-1\t8.0.1-2")
	if err != nil || len(r.Items) != 1 || r.Rejected != 0 {
		t.Errorf("three fields: %v %+v", err, r)
	}
	if r, err = ParseRpmUpdates("#pw-v1 rpm-updates\n"); err != nil || len(r.Items) != 0 || r.Absent {
		t.Errorf("empty: %v %+v", err, r)
	}
}

func TestParseRpmOrigin(t *testing.T) {
	in := "#pw-v1 rpm-origin\n@distro\tknown\n" +
		"docker-ce\t3:26.1.0-1.el9\tDocker-Inc\t\t\n" +
		"epel-release\t9-7.el9\tFedora-Project\t\t\n" +
		"mytool\t1.0-1\tunknown-vendor\n"
	o, err := ParseRpmOrigin(in)
	if err != nil || !o.Known || len(o.Packages) != 3 || o.Rejected != 0 {
		t.Fatalf("%v %+v", err, o)
	}
	if o.Packages[0].Name != "docker-ce" || o.Packages[0].Origin != "Docker-Inc" {
		t.Errorf("%+v", o.Packages[0])
	}
	o, err = ParseRpmOrigin("#pw-v1 rpm-origin\n@distro\tunknown\n")
	if err != nil || o.Known || len(o.Packages) != 0 {
		t.Errorf("unknown: %v %+v", err, o)
	}
	// Rows are not allowed without a known distro; a dpkg header is not accepted.
	o, _ = ParseRpmOrigin("#pw-v1 rpm-origin\n@distro\tunknown\nx\t1-1\tV\t\t\n")
	if len(o.Packages) != 0 || o.Rejected != 1 {
		t.Errorf("rows without a known distro: %+v", o)
	}
	if _, err := ParseRpmOrigin("#pw-v1 dpkg-origin\n@distro\tknown\n"); !errors.Is(err, ErrBadHeader) {
		t.Errorf("err=%v", err)
	}
}

func TestParseOSRpm(t *testing.T) {
	cases := []struct{ pretty, id, ver string }{
		{"Rocky Linux 9.3 (Blue Onyx)", "rocky", "9"},
		{"Rocky Linux 8.10 (Green Obsidian)", "rocky", "8"},
		{"Red Hat Enterprise Linux 9.3 (Plow)", "redhat", "9"},
		{"Red Hat Enterprise Linux 8.9 (Ootpa)", "redhat", "8"},
		{"Red Hat Enterprise Linux Server 7.9 (Maipo)", "redhat", "7"},
		{"AlmaLinux 9.3 (Shamrock Pampas Cat)", "alma", "9"},
		{"CentOS Stream 9", "centos", "9"},
		{"CentOS Linux 7 (Core)", "centos", "7"},
		{"Oracle Linux Server 9.3", "oracle", "9"},
		{"Fedora Linux 39 (Server Edition)", "fedora", "39"},
		{"SUSE Linux Enterprise Server 15 SP5", "sles", "15.5"},
		{"SUSE Linux Enterprise Server 15", "sles", "15"},
		{"SUSE Linux Enterprise Server 12 SP5", "sles", "12.5"},
		{"SUSE Linux Enterprise Server 16.0", "sles", "16.0"},
		{"openSUSE Leap 15.5", "opensuse-leap", "15.5"},
		{"openSUSE Leap 15.6", "opensuse-leap", "15.6"},
		{"Debian GNU/Linux 12 (bookworm)", "debian", "12"},
		// not matched: never guessed
		{"openSUSE Tumbleweed", "", ""},
		{"Rocky Linux", "", ""},
		{"Amazon Linux 2023", "", ""},
		{"Red Hat Enterprise Linux CoreOS 4.14", "", ""},
		{"SUSE Linux Enterprise Desktop 15 SP5", "", ""},
	}
	for _, c := range cases {
		o, err := ParseOS(`{"os_type":"linux","product_name":"` + c.pretty + `"}`)
		if err != nil {
			t.Errorf("%s: %v", c.pretty, err)
			continue
		}
		if o.ID != c.id || o.Version != c.ver {
			t.Errorf("%s: got %q %q want %q %q", c.pretty, o.ID, o.Version, c.id, c.ver)
		}
		if (c.id != "") != o.Supported() {
			t.Errorf("%s: Supported() wrong", c.pretty)
		}
	}
}

func TestPackageFormat(t *testing.T) {
	for id, want := range map[string]string{"debian": "deb", "ubuntu": "deb", "rocky": "rpm", "sles": "rpm", "opensuse-leap": "rpm", "": "", "arch": ""} {
		if got := (OS{ID: id}).PackageFormat(); got != want {
			t.Errorf("%q: %q want %q", id, got, want)
		}
	}
	if !(OS{ID: "sles"}).Zypper() || (OS{ID: "rocky"}).Zypper() {
		t.Error("Zypper")
	}
}

func FuzzParseRpm(f *testing.F) {
	f.Add(rockyRpm)
	f.Add("#pw-v1 rpm\n@absent\n")
	f.Add("#pw-v1 rpm\na\t\t1\t1\tx\t\n")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRpm(s)
		if err != nil {
			return
		}
		for _, p := range r.Items {
			if p.Name == "" || p.Version == "" || strings.ContainsAny(p.Name+p.Version+p.Arch+p.SourceName+p.SourceVersion, " \t\n'\"$`;|&<>\\") {
				t.Fatalf("unsafe package %+v", p)
			}
		}
	})
}
