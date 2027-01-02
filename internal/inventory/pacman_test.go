package inventory

import (
	"strings"
	"testing"
)

func TestParsePacman(t *testing.T) {
	in := "#pw-v1 pacman\n" +
		"bash\t5.2.037-2\tx86_64\trepo\n" +
		"ca-certificates\t20240618-1\tany\trepo\n" +
		"libxml2\t1:2.14.4-1\tx86_64\trepo\n" +
		"yay\t12.4.2-1\tx86_64\tforeign\n" +
		"python-foo@bar\t1.0-1\tany\trepo\n" +
		"Bad Name\t1-1\tx86_64\trepo\n" + // bad name
		"x\t1;rm\tx86_64\trepo\n" + // bad version
		"x\t1-1\tX86\trepo\n" + // bad arch
		"x\t1-1\tx86_64\taur\n" + // bad origin
		"short\t1-1\tx86_64\n" + // too few fields
		"y\t1-1\tx86_64\trepo\textra\n" // too many fields
	l, err := ParsePacman(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 5 || l.Rejected != 6 {
		t.Fatalf("packages=%d rejected=%d", len(l.Packages), l.Rejected)
	}
	if len(l.Foreign) != 1 || l.Foreign[0].Name != "yay" || l.Foreign[0].Origin != PacmanForeign {
		t.Errorf("foreign: %+v", l.Foreign)
	}
	if p := l.Packages[2]; p.Version != "1:2.14.4-1" || p.SourceName != "libxml2" || p.SourceVersion != p.Version {
		t.Errorf("got %+v", p)
	}
}

func TestParsePacmanHeaderAndLimits(t *testing.T) {
	for _, in := range []string{"", "bash\t1\tx86_64\trepo\n", "#pw-v1 dpkg\n", "#pw-v2 pacman\n", " #pw-v1 pacman\n", "#pw-v1 pacman-upgradable\n"} {
		if _, err := ParsePacman(in); err != ErrBadHeader {
			t.Errorf("%q: want ErrBadHeader, got %v", in, err)
		}
	}
	if _, err := ParsePacman("#pw-v1 pacman\n" + strings.Repeat("x\n", MaxLines+1)); err != ErrTooManyRows {
		t.Errorf("want ErrTooManyRows, got %v", err)
	}
	// CR must not slip through any field rule.
	l, _ := ParsePacman("#pw-v1 pacman\nbash\t1-1\tx86_64\trepo\r\n")
	if len(l.Packages) != 0 || l.Rejected != 1 {
		t.Errorf("CR in last field: %+v", l)
	}
	// A header with no rows parses with no package (the collector treats that as incomplete).
	l, err := ParsePacman("#pw-v1 pacman\n")
	if err != nil || len(l.Packages) != 0 {
		t.Errorf("header only: %+v %v", l, err)
	}
}

func TestParsePacmanUpgradable(t *testing.T) {
	in := "#pw-v1 pacman-upgradable\n" +
		"bash\t5.2.037-2\t5.2.037-3\n" +
		"libxml2\t1:2.14.4-1\t1:2.14.5-1\n" +
		"evil;x\t1\t2\n" +
		"two\t1\n" +
		"four\t1\t2\textra\n"
	r, err := ParsePacmanUpgradable(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Items) != 2 || r.Rejected != 3 || r.Items[1].Candidate != "1:2.14.5-1" || r.Items[0].OriginSuite != "" {
		t.Errorf("got %+v", r)
	}
	if _, err := ParsePacmanUpgradable("#pw-v1 apt-upgradable\n"); err != ErrBadHeader {
		t.Errorf("apt header must be refused: %v", err)
	}
	if r, err := ParsePacmanUpgradable("#pw-v1 pacman-upgradable\n"); err != nil || len(r.Items) != 0 {
		t.Errorf("header only is an empty list: %+v %v", r, err)
	}
}

func TestParseOSArch(t *testing.T) {
	const tail = `,"architecture":"x86_64","kernel":"6.12.1-arch1-1"}`
	o, err := ParseOS(`{"os_type":"linux","product_name":"Arch Linux"` + tail)
	if err != nil || o.ID != OSArch || o.Version != OSArchVersion || !o.IsArch() || o.Supported() {
		t.Errorf("Arch Linux: %+v %v", o, err)
	}
	// Derivatives have their own repositories: not covered by the Arch tracker.
	for _, n := range []string{"Manjaro Linux", "EndeavourOS", "Arch Linux ARM", "Arch Linux 2", "arch linux", "ArchLabs Linux"} {
		o, err := ParseOS(`{"os_type":"linux","product_name":"` + n + `"` + tail)
		if err != nil || o.ID != "" || o.IsArch() {
			t.Errorf("%s must not be Arch: %+v %v", n, o, err)
		}
	}
}

func FuzzParsePacman(f *testing.F) {
	f.Add("#pw-v1 pacman\nbash\t5.2\tx86_64\trepo\nyay\t1-1\tany\tforeign\n")
	f.Add("#pw-v1 pacman\n\t\t\t\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		l, err := ParsePacman(s)
		if err != nil {
			return
		}
		if len(l.Packages)+l.Rejected > MaxLines || len(l.Foreign) > len(l.Packages) {
			t.Fatal("row counts out of range")
		}
		for _, p := range l.Packages {
			if !match(rePacName, p.Name) || !match(reVersion, p.Version) || !match(rePacArch, p.Arch) {
				t.Fatalf("invalid item accepted: %+v", p)
			}
		}
	})
}

func FuzzParsePacmanUpgradable(f *testing.F) {
	f.Add("#pw-v1 pacman-upgradable\nbash\t1-1\t1-2\n")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParsePacmanUpgradable(s)
		if err != nil {
			return
		}
		for _, u := range r.Items {
			if !match(rePacName, u.Name) || !match(reVersion, u.Current) || !match(reVersion, u.Candidate) || u.OriginSuite != "" {
				t.Fatalf("invalid item accepted: %+v", u)
			}
		}
	})
}

func TestParsePacmanAbsent(t *testing.T) {
	l, err := ParsePacman("#pw-v1 pacman\n@absent\n")
	if err != nil || !l.Absent || len(l.Packages) != 0 || l.Rejected != 0 {
		t.Fatalf("%+v %v", l, err)
	}
	r, err := ParsePacmanUpgradable("#pw-v1 pacman-upgradable\n@absent\n")
	if err != nil || !r.Absent || len(r.Items) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if l, _ = ParsePacman("#pw-v1 pacman\nbash\t1-1\tx86_64\trepo\n"); l.Absent {
		t.Error("a normal list is not absent")
	}
}
