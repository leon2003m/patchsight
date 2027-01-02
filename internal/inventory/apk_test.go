package inventory

import (
	"strings"
	"testing"
)

const apkFixture = "#pw-v1 apk\n" +
	"busybox\t1.37.0-r12\tx86_64\tbusybox\n" +
	"libcrypto3\t3.3.2-r1\tx86_64\topenssl\n" +
	"musl\t1.2.5-r9\tx86_64\tmusl\n" +
	"zlib\t1.3.1-r2\tx86_64\tzlib\n"

func TestParseApk(t *testing.T) {
	r, err := ParseApk(apkFixture)
	if err != nil || r.Rejected != 0 || r.Absent || len(r.Items) != 4 {
		t.Fatalf("ParseApk = %+v, %v", r, err)
	}
	p := r.Items[1]
	// the advisories hang off the origin: libcrypto3 is matched as openssl
	if p.Name != "libcrypto3" || p.Version != "3.3.2-r1" || p.Arch != "x86_64" || p.SourceName != "openssl" || p.SourceVersion != "3.3.2-r1" {
		t.Errorf("row = %+v", p)
	}
}

func TestParseApkRejectsAndAbsent(t *testing.T) {
	bad := "#pw-v1 apk\nmusl\t1.2.5-r9\tx86_64\tmusl\nevil;name\t1.0-r0\tx86_64\tx\nshort\t1.0\n"
	r, err := ParseApk(bad)
	if err != nil || r.Rejected != 2 || len(r.Items) != 1 {
		t.Errorf("rejected rows: %+v, %v", r, err)
	}
	r, err = ParseApk("#pw-v1 apk\n@absent\n")
	if err != nil || !r.Absent || len(r.Items) != 0 {
		t.Errorf("absent: %+v, %v", r, err)
	}
	if _, err := ParseApk("#pw-v1 dpkg\nmusl\t1\tx\tx\n"); err == nil {
		t.Error("another header accepted")
	}
	if _, err := ParseApk("musl\t1.2.5-r9\tx86_64\tmusl\n"); err == nil {
		t.Error("no header accepted")
	}
}

func TestParseApkUpgradable(t *testing.T) {
	r, err := ParseApkUpgradable("#pw-v1 apk-upgradable\nlibcrypto3\t3.3.2-r1\t3.3.2-r2\nmusl\t1.2.5-r9\t1.2.5-r10\n")
	if err != nil || len(r.Items) != 2 || r.Items[0].Candidate != "3.3.2-r2" || r.Items[0].Current != "3.3.2-r1" {
		t.Errorf("ParseApkUpgradable = %+v, %v", r, err)
	}
	r, err = ParseApkUpgradable("#pw-v1 apk-upgradable\n")
	if err != nil || len(r.Items) != 0 || r.Absent {
		t.Errorf("empty list (nothing to upgrade): %+v, %v", r, err)
	}
	r, _ = ParseApkUpgradable("#pw-v1 apk-upgradable\n@absent\n")
	if !r.Absent {
		t.Error("absent not seen")
	}
	r, _ = ParseApkUpgradable("#pw-v1 apk-upgradable\nmusl\t1.2.5-r9\n")
	if r.Rejected != 1 {
		t.Errorf("short row: %+v", r)
	}
}

func TestAlpineHostOS(t *testing.T) {
	o := OSFromPretty("Alpine Linux v3.21")
	if o.ID != OSAlpine || o.Version != "3.21" || !o.Supported() || o.PackageFormat() != FormatAPK {
		t.Errorf("Alpine host = %+v", o)
	}
	// a rolling or unreleased Alpine has no advisories to match: not supported, never clean
	for _, p := range []string{"Alpine Linux edge", "Alpine Linux v3", "postmarketOS v24.06", "Alpine Linux v3.21 (custom)"} {
		if o := OSFromPretty(p); o.ID != "" || o.Supported() || o.Pretty != p {
			t.Errorf("%q = %+v, want unsupported", p, o)
		}
	}
}

// ParseOS keeps a host of another kernel as "not supported": the OS name is known, no ID is set.
func TestParseOSOtherKernel(t *testing.T) {
	o, err := ParseOS(`{"os_type":"freebsd","product_name":"FreeBSD 14.1-RELEASE"}`)
	if err != nil || o.ID != "" || o.Pretty != "FreeBSD 14.1-RELEASE" || o.Supported() {
		t.Errorf("FreeBSD = %+v, %v", o, err)
	}
	if _, err := ParseOS(`{"os_type":"freebsd"}`); err == nil {
		t.Error("a host without an OS name must still be an error (no OS data)")
	}
}

// supportMatrix is the table of docs/INSTALL.md ("Supported operating systems"): a PRETTY_NAME and
// whether PatchSight can match CVEs for it.
var supportMatrix = []struct {
	pretty    string
	supported bool
	id        string
}{
	{"Debian GNU/Linux 12 (bookworm)", true, "debian"},
	{"Ubuntu 24.04.5 LTS", true, "ubuntu"},
	{"Red Hat Enterprise Linux 9.4 (Plow)", true, OSRedHat},
	{"Rocky Linux 9.3 (Blue Onyx)", true, OSRocky},
	{"AlmaLinux 9.4 (Seafoam Ocelot)", true, OSAlma},
	{"Oracle Linux Server 9.4", true, OSOracle},
	{"CentOS Stream 9", true, OSCentOS},
	{"Fedora Linux 40 (Server Edition)", true, OSFedora},
	{"SUSE Linux Enterprise Server 15 SP5", true, OSSLES},
	{"openSUSE Leap 15.6", true, OSOpenSUSELeap},
	{"Alpine Linux v3.21", true, OSAlpine},
	{"Arch Linux", true, OSArch},
	{"openSUSE Tumbleweed", false, ""},
	{"Amazon Linux 2023.6.20241010", false, ""},
	{"Amazon Linux 2", false, ""},
	{"Gentoo Linux", false, ""},
	{"Manjaro Linux", false, ""},
	{"Alpine Linux edge", false, ""},
	{"FreeBSD 14.1-RELEASE", false, ""},
	{"Void Linux", false, ""},
	{"NixOS 24.05 (Uakari)", false, ""},
}

func TestSupportMatrix(t *testing.T) {
	for _, c := range supportMatrix {
		o := OSFromPretty(c.pretty)
		if o.ID != c.id || (o.ID != "") != c.supported {
			t.Errorf("%q: ID %q, want %q", c.pretty, o.ID, c.id)
		}
		if !c.supported && (o.Supported() || o.IsArch() || o.PackageFormat() != "" || o.Pretty != c.pretty) {
			t.Errorf("%q must be unsupported but named: %+v", c.pretty, o)
		}
	}
	if !strings.Contains(apkFixture, "libcrypto3") {
		t.Fatal("fixture")
	}
}
