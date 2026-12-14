package fixplan

import (
	"reflect"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestCompareDeb(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"1.0-1", "1.0-2", -1},
		{"1:0.5", "2.0", 1},    // epoch wins
		{"0:1.0", "1.0", 0},    // explicit zero epoch
		{"1.0~rc1", "1.0", -1}, // tilde sorts before end
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0~~", "1.0~", -1},
		{"1.0+b1", "1.0", 1},
		{"1.0a", "1.0", 1},   // letter after end
		{"1.0a", "1.0+", -1}, // letters before punctuation
		{"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", -1},
		{"3.0.11-1~deb12u2", "3.0.14-1~deb12u1", -1},
		{"2.36-9+deb12u3", "2.36-9+deb12u10", -1},
		{"1.0-1-2", "1.0-1-10", -1}, // revision splits at the last hyphen
		{"001", "1", 0},
		{"1.0", "1.0.0", -1},
		{"5.10.0-1ubuntu1", "5.10.0-1ubuntu1.1", -1},
		{"99999999999999999999", "99999999999999999998", 1},
	}
	for _, c := range cases {
		if got := CompareDeb(c.a, c.b); got != c.want {
			t.Errorf("CompareDeb(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
		if got := CompareDeb(c.b, c.a); got != -c.want {
			t.Errorf("CompareDeb(%q,%q)=%d want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestChooseTarget(t *testing.T) {
	cases := []struct {
		name, inst, fixed, want string
		note                    bool
	}{
		{"single", "3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "3.0.11-1~deb12u2", false},
		{"same branch preferred", "3.0.11-1~deb12u1", "3.0.14-1, 3.0.11-1~deb12u2", "3.0.11-1~deb12u2", false},
		{"older branch listed is ignored", "3.0.14-1", "3.0.11-1~deb12u2, 3.0.15-1", "3.0.15-1", false},
		{"unclear branch -> lowest newer", "1.0-1", "2.0-1, 3.0-1", "2.0-1", true},
		{"nothing newer", "5.0-1", "4.0-1, 4.5-1", "4.0-1", true},
		{"epoch counts", "1:1.0-1", "1:1.2-1, 2.0-1", "1:1.2-1", false},
		{"epoch makes it newer", "1.0-1", "1:0.5-1", "1:0.5-1", false},
		{"tilde", "1.0~rc1-1", "1.0-1", "1.0-1", false},
		{"spaces tolerated", "1-1", " 1-2 ,  ", "1-2", false},
		{"empty", "1", "", "", false},
	}
	for _, c := range cases {
		got, note := ChooseTargetFor(nil, c.inst, c.fixed)
		if got != c.want || (note != "") != c.note {
			t.Errorf("%s: got %q note=%q, want %q note=%v", c.name, got, note, c.want, c.note)
		}
	}
}

func tg(cve, pkg, inst, fixed, sev string) store.ProposalTarget {
	return store.ProposalTarget{VulnID: cve, Pkg: pkg, Installed: inst, FixedVersion: fixed, Severity: sev}
}

func TestBuildHighestTargetAndCounts(t *testing.T) {
	p := Build([]store.ProposalTarget{
		tg("CVE-1", "curl", "7.88.1-10", "7.88.1-10+deb12u5", "LOW"),
		tg("CVE-2", "curl", "7.88.1-10", "7.88.1-10+deb12u7, 8.5.0-2", "CRITICAL"),
		tg("CVE-3", "curl", "7.88.1-10", "7.88.1-10+deb12u6", "MEDIUM"),
		tg("CVE-3", "curl", "7.88.1-10", "7.88.1-10+deb12u6", "MEDIUM"), // duplicate
	}, nil)
	if len(p.Groups) != 1 || len(p.Groups[0].Upgrades) != 1 {
		t.Fatalf("%+v", p)
	}
	u := p.Groups[0].Upgrades[0]
	if u.Target != "7.88.1-10+deb12u7" || u.CVEs != 3 || u.Severity != "CRITICAL" || u.Note != "" {
		t.Errorf("%+v", u)
	}
	if p.Command != "apt-get update && apt-get install --only-upgrade curl" {
		t.Errorf("command %q", p.Command)
	}
}

func TestBuildEpochTildeTarget(t *testing.T) {
	p := Build([]store.ProposalTarget{
		tg("CVE-1", "foo", "1:2.0-1", "1:2.1~rc1-1", "HIGH"),
		tg("CVE-2", "foo", "1:2.0-1", "1:2.1-1", "HIGH"),
	}, nil)
	if got := p.Groups[0].Upgrades[0].Target; got != "1:2.1-1" {
		t.Errorf("%q", got)
	}
}

func TestBuildSourceGrouping(t *testing.T) {
	pkgs := []inventory.Package{
		{Name: "libssl3", SourceName: "openssl"}, {Name: "openssl", SourceName: "openssl"},
		{Name: "curl", SourceName: "curl"},
	}
	p := Build([]store.ProposalTarget{
		tg("CVE-1", "libssl3", "3.0.1-1", "3.0.2-1", "HIGH"),
		tg("CVE-1", "openssl", "3.0.1-1", "3.0.2-1", "HIGH"),
		tg("CVE-2", "curl", "7.1-1", "7.2-1", "LOW"),
		tg("CVE-3", "mystery", "1", "2", "MEDIUM"), // not in inventory
	}, pkgs)
	if len(p.Groups) != 3 {
		t.Fatalf("%+v", p.Groups)
	}
	if p.Groups[0].Source != "openssl" || len(p.Groups[0].Upgrades) != 2 || p.Groups[0].Upgrades[0].Pkg != "libssl3" {
		t.Errorf("openssl group %+v", p.Groups[0])
	}
	if p.Groups[1].Source != "" || p.Groups[1].Upgrades[0].Pkg != "mystery" { // MEDIUM before LOW
		t.Errorf("unknown source group %+v", p.Groups[1])
	}
	if want := "apt-get update && apt-get install --only-upgrade libssl3 openssl mystery curl"; p.Command != want {
		t.Errorf("command %q", p.Command)
	}
}

func TestBuildRejectsUnsafeNames(t *testing.T) {
	p := Build([]store.ProposalTarget{
		tg("CVE-1", "evil; rm -rf /", "1", "2", "HIGH"),
		tg("CVE-2", "good", "1", "2", "HIGH"),
		tg("CVE-3", "badver", "1", "2$(x)", "HIGH"),
	}, nil)
	if strings.Contains(p.Command, "evil") || strings.Contains(p.Command, "badver") || strings.Contains(p.Command, ";") {
		t.Errorf("unsafe command %q", p.Command)
	}
	if !strings.HasSuffix(p.Command, "--only-upgrade good") || len(p.Skipped) != 2 {
		t.Errorf("%q %v", p.Command, p.Skipped)
	}
	if got := Build(nil, nil); got.Command != "" || len(got.Groups) != 0 {
		t.Errorf("%+v", got)
	}
}

func TestHints(t *testing.T) {
	cases := []struct {
		pkgs []string
		want []string // texts containing
	}{
		{[]string{"linux-image-6.1.0-18-amd64"}, []string{"Reboot"}},
		{[]string{"proxmox-kernel-6.8.12-4-pve-signed"}, []string{"Reboot"}},
		{[]string{"pve-kernel-5.15.0-1-pve"}, []string{"Reboot"}},
		{[]string{"libc6", "curl"}, []string{"Restart"}},
		{[]string{"openssl", "libssl3", "systemd", "dbus"}, []string{"Restart"}},
		{[]string{"linux-image-6.1.0-18-amd64", "libssl3"}, []string{"Reboot", "Restart"}},
		{[]string{"curl", "bash", "linux-libc-dev"}, nil},
	}
	for _, c := range cases {
		hs := Hints(c.pkgs)
		var got []string
		for _, h := range hs {
			got = append(got, strings.SplitN(h.Text, " ", 2)[0])
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: got %v want %v", c.pkgs, got, c.want)
		}
	}
	hs := Hints([]string{"libssl3", "curl", "openssl"})
	if len(hs) != 1 || !reflect.DeepEqual(hs[0].Pkgs, []string{"libssl3", "openssl"}) {
		t.Errorf("%+v", hs)
	}
}

func TestSummary(t *testing.T) {
	ts := []store.ProposalTarget{tg("1", "openssl", "", "x", ""), tg("2", "openssl", "", "x", ""), tg("3", "libssl3", "", "x", ""), tg("4", "curl", "", "x", "")}
	if got := Summary(ts); got != "upgrade 3 packages: openssl, libssl3, curl" {
		t.Error(got)
	}
	if got := Summary(ts[:1]); got != "upgrade 1 package: openssl" {
		t.Error(got)
	}
	var many []store.ProposalTarget
	for _, n := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		many = append(many, tg(n, n, "", "x", ""))
	}
	if got := Summary(many); got != "upgrade 7 packages: a, b, c, d, e and 2 more" {
		t.Error(got)
	}
	if Summary(nil) != "" {
		t.Error("empty")
	}
}

func TestManualFixes(t *testing.T) {
	fs := []store.Finding{
		{Ecosystem: "pypi", Pkg: "requests", Installed: "2.0", Path: "/opt/app/venv", VulnID: "A", FixedVersion: "2.31.0"},
		{Ecosystem: "pypi", Pkg: "requests", Installed: "2.0", Path: "/opt/app/venv", VulnID: "B", FixedVersion: "2.32.0"},
		{Ecosystem: "npm", Pkg: "lodash", Installed: "4.0.0", Path: "/srv/x", VulnID: "C", FixedVersion: "4.17.21"},
		{Ecosystem: "npm", Pkg: "nofix", Installed: "1", VulnID: "D"},
		{Ecosystem: "deb", Pkg: "curl", Installed: "1", VulnID: "E", FixedVersion: "2"},
		{Ecosystem: "", Pkg: "bash", Installed: "1", VulnID: "F", FixedVersion: "2"},
	}
	got := ManualFixes(fs)
	want := []Manual{
		{"pypi", "requests", "2.0", "/opt/app/venv", "2.32.0", 2},
		{"npm", "lodash", "4.0.0", "/srv/x", "4.17.21", 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v", got)
	}
}

func TestSummaryWith(t *testing.T) {
	up := tg("1", "curl", "7.0-1", "8.0-2", "HIGH")
	up2 := tg("2", "openssl", "3.0.1-1", "3.0.2-1", "HIGH")
	k1 := tg("3", "linux-image-6.1.0-18-amd64", "6.1.76-1", "6.1.90-1", "HIGH")
	k2 := tg("4", "linux-image-6.1.0-17-amd64", "6.1.69-1", "6.1.90-1", "HIGH")
	rm := tg("5", "libssl1.1", "1.1.1n-0+deb11u5", "3.0.11-1~deb12u2", "HIGH")
	ap := apt(true, "curl", "8.0-2", "openssl", "3.0.2-1")
	cases := []struct {
		name string
		ts   []store.ProposalTarget
		o    *Opts
		want string
	}{
		{"upgrade only, same text as without data", []store.ProposalTarget{up, up2}, &Opts{Apt: ap}, "upgrade 2 packages: curl, openssl"},
		{"kernel ABI", []store.ProposalTarget{k1, k2}, &Opts{Apt: ap}, "kernel: upgrade metapackage + reboot (2)"},
		{"obsolete remove", []store.ProposalTarget{rm}, &Opts{Apt: ap}, "remove 1 obsolete package: libssl1.1"},
		{"container kernel", []store.ProposalTarget{k1, k2}, &Opts{Apt: ap, Container: "lxc"}, "2 kernel packages without effect (container)"},
		{"container kernel single", []store.ProposalTarget{k1}, &Opts{Apt: ap, Container: "lxc"}, "1 kernel package without effect (container)"},
		{"mixed", []store.ProposalTarget{up, k1, k2, rm, up2}, &Opts{Apt: ap},
			"upgrade 2 packages: curl, openssl; kernel: upgrade metapackage + reboot (2); remove 1 obsolete package: libssl1.1"},
		{"mixed in a container", []store.ProposalTarget{up, k1, rm}, &Opts{Apt: ap, Container: "docker"},
			"upgrade 1 package: curl; remove 1 obsolete package: libssl1.1; 1 kernel package without effect (container)"},
		{"empty host data: kernel and obsolete packages are not upgrades", []store.ProposalTarget{up, k1, rm}, &Opts{}, "upgrade 1 package: curl; kernel: upgrade metapackage + reboot (1); remove 1 obsolete package: libssl1.1"},
		{"nil opts: kernel apart, no remove advice without host data", []store.ProposalTarget{up, k1, rm}, nil, "upgrade 2 packages: curl, libssl1.1; kernel: upgrade metapackage + reboot (1)"},
		{"no fixed version: stays an upgrade", []store.ProposalTarget{tg("9", "foo", "1", "", "LOW")}, &Opts{Apt: ap}, "upgrade 1 package: foo"},
	}
	for _, c := range cases {
		if got := SummaryWith(c.ts, c.o); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	var many []store.ProposalTarget
	for _, n := range []string{"liba1.1", "libb1.1", "libc1.1", "libd1.1", "libe1.1", "libf1.1", "libg1.1"} {
		many = append(many, tg(n, n, "1.1.1-0+deb11u1", "3.0.1-1~deb12u1", "LOW"))
	}
	if got := SummaryWith(many, &Opts{Apt: ap}); got != "remove 7 obsolete packages: liba1.1, libb1.1, libc1.1, libd1.1, libe1.1 and 2 more" {
		t.Error(got)
	}
	if SummaryWith(nil, &Opts{}) != "" {
		t.Error("empty")
	}
}
