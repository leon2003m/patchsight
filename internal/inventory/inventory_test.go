package inventory

import (
	"strings"
	"testing"
)

func TestParseDpkg(t *testing.T) {
	in := "#pw-v1 dpkg\n" +
		"bash\t5.2.15-2\tamd64\tbash\t5.2.15-2\n" +
		"libc6\t2.36-9+deb12u4\tamd64\tglibc\t2.36-9+deb12u4\n" +
		"Bad Name\t1\tamd64\tx\t1\n" + // bad name
		"short\t1\tamd64\n" + // too few fields
		"x\t1;rm\tamd64\tx\t1\n" + // bad version
		"y\t1\tamd64\ty\t1\textra\n" // too many fields
	r, err := ParseDpkg(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 2 || r.Rejected != 4 {
		t.Fatalf("items=%d rejected=%d", len(r.Items), r.Rejected)
	}
	if r.Items[1].SourceName != "glibc" {
		t.Errorf("got %+v", r.Items[1])
	}
}

func TestHeaderAndLimits(t *testing.T) {
	for _, in := range []string{"", "bash\t1\ta\tb\t1\n", "#pw-v1 docker\n", "#pw-v2 dpkg\n", " #pw-v1 dpkg\n"} {
		if _, err := ParseDpkg(in); err != ErrBadHeader {
			t.Errorf("%q: want ErrBadHeader, got %v", in, err)
		}
	}
	if _, err := ParseDpkg("#pw-v1 dpkg\n" + strings.Repeat("x\n", MaxLines+1)); err != ErrTooManyRows {
		t.Errorf("want ErrTooManyRows, got %v", err)
	}
	if _, err := ParseDpkg("#pw-v1 dpkg\n" + strings.Repeat("a", MaxValueBytes)); err != ErrTooLarge {
		t.Errorf("want ErrTooLarge, got %v", err)
	}
	long := strings.Repeat("a", MaxFieldBytes+1)
	r, err := ParseDpkg("#pw-v1 dpkg\n" + long + "\t1\tamd64\ta\t1\n")
	if err != nil || r.Rejected != 1 || len(r.Items) != 0 {
		t.Errorf("long field must be rejected: %+v %v", r, err)
	}
	// Exactly at the line limit is fine.
	if _, err := ParseDpkg("#pw-v1 dpkg\n" + strings.Repeat("x\n", MaxLines)); err != nil {
		t.Errorf("at limit: %v", err)
	}
}

func TestNewlineTricks(t *testing.T) {
	// CR must not slip through any field regex.
	r, _ := ParseDpkg("#pw-v1 dpkg\r\nbash\t1\tamd64\tbash\t1\r\n")
	if len(r.Items) != 0 {
		t.Error("CRLF input must not parse")
	}
	r, _ = ParseDpkg("#pw-v1 dpkg\nbash\t1\tamd64\tbash\t1\r\n")
	if len(r.Items) != 0 || r.Rejected != 1 {
		t.Errorf("CR in last field: %+v", r)
	}
}

func TestParseUpgradable(t *testing.T) {
	in := "#pw-v1 apt-upgradable\n" +
		"openssl\t3.0.11-1\t3.0.13-1\ttrixie-security\n" +
		"curl\t1\t2\t\n" + // empty suite is allowed
		"curl\t1\t2\tbad suite\n"
	r, err := ParseUpgradable(in)
	if err != nil || len(r.Items) != 2 || r.Rejected != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	// Zabbix strips the trailing tab of an empty suite on the last line.
	r, err = ParseUpgradable("#pw-v1 apt-upgradable\nzlib\t1\t2")
	if err != nil || len(r.Items) != 1 || r.Items[0].OriginSuite != "" {
		t.Fatalf("stripped suite: %+v %v", r, err)
	}
	r, err = ParseUpgradable("#pw-v1 apt-upgradable\nzlib\t1")
	if err != nil || len(r.Items) != 0 || r.Rejected != 1 {
		t.Fatalf("two fields: %+v %v", r, err)
	}
}

func TestParseDocker(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	in := "#pw-v1 docker\n" +
		"web\tnginx:1.25\t" + digest + "\tshop\trunning\n" +
		"local\tmyimg:dev\t\t\trunning\n" + // locally built, no digest/project
		"bad\tnginx\tsha256:xyz\tshop\trunning\n" +
		"bad2\t-x\t\t\trunning\n"
	r, err := ParseDocker(in)
	if err != nil || len(r.Items) != 2 || r.Rejected != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestParseReboot(t *testing.T) {
	for in, want := range map[string]bool{"0": false, "1": true, "1\n": true, " 0 ": false} {
		got, err := ParseReboot(in)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "2", "true", "01", strings.Repeat("1", 100)} {
		if _, err := ParseReboot(in); err == nil {
			t.Errorf("%q should fail", in)
		}
	}
}

func TestParseOS(t *testing.T) {
	const tail = `,"architecture":"x86_64","kernel":"6.1.0","version_full":"Linux version 6.1.0 (gcc)"}`
	good := []struct{ in, id, ver string }{
		{`{"os_type":"linux","product_name":"Debian GNU/Linux 12 (bookworm)"` + tail, "debian", "12"},
		{`{"os_type":"linux","product_name":"Debian GNU/Linux 13 (trixie)"` + tail, "debian", "13"},
		{`{"os_type":"linux","product_name":"Ubuntu 24.04.5 LTS"` + tail, "ubuntu", "24.04"},
		{`{"os_type":"linux","product_name":"Ubuntu 22.04 LTS"` + tail, "ubuntu", "22.04"},
		{`{"os_type":"linux","product_name":"Debian GNU/Linux trixie/sid"` + tail, "", ""},
		{`{"os_type":"linux","product_name":"Alpine Linux v3.20"` + tail, "alpine", "3.20"},
		{`{"os_type":"linux","product_name":"Gentoo Linux"` + tail, "", ""},
	}
	for _, g := range good {
		o, err := ParseOS(g.in)
		if err != nil || o.ID != g.id || o.Version != g.ver || o.Pretty == "" || o.Supported() != (g.id != "") {
			t.Errorf("ParseOS(%s) = %+v, %v", g.in, o, err)
		}
	}
	bad := []string{
		``, `[]`, `{"os_type":"linux"}`, `{"os_type":"linux","product_name":"Debian\u0000 12"}`,
		`{"os_type":"linux","product_name":"<script>"}`,
		`{"os_type":"linux","product_name":"Ubuntu 24.04 LTS"} x`,
		`{"os_type":"linux","product_name":"` + strings.Repeat("a", 200) + `"}`,
		`{"os_type":"linux","product_name":"` + strings.Repeat("a", MaxOSBytes) + `"}`,
	}
	for _, b := range bad {
		if _, err := ParseOS(b); err == nil {
			t.Errorf("ParseOS(%.60q) accepted", b)
		}
	}
}

func FuzzParseOS(f *testing.F) {
	f.Add(`{"os_type":"linux","product_name":"Ubuntu 24.04.5 LTS"}`)
	f.Fuzz(func(t *testing.T, s string) {
		o, err := ParseOS(s)
		if err != nil {
			return
		}
		if !rePretty.MatchString(o.Pretty) || (o.ID != "" && o.ID != "debian" && o.ID != "ubuntu" && o.ID != OSArch) {
			t.Fatalf("invalid OS accepted: %+v", o)
		}
	})
}

func TestParseUpgradableForeignArchName(t *testing.T) {
	r, err := ParseUpgradable("#pw-v1 apt-upgradable\nlibfoo:i386\t1\t2\t\nlibfoo:\t1\t2\t\n:i386\t1\t2\t\nlibfoo:i386:x\t1\t2\t\n")
	if err != nil || len(r.Items) != 1 || r.Items[0].Name != "libfoo:i386" || r.Rejected != 3 {
		t.Fatalf("%+v %v", r, err)
	}
}
