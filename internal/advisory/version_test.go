package advisory

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"10.0.9", "10.0.11", -1}, // numeric, not textual
		{"10.0.11", "10.0.9", 1},
		{"10.0.11", "10.0.11", 0},
		{"10.0", "10.0.0", 0},
		{"10", "10.0.0.0", 0},
		{"v10.0.1", "10.0.1", 0},
		{"11.0.0-rc1", "11.0.0", -1},
		{"11.0.0", "11.0.0-rc1", 1},
		{"11.0.0-rc1", "11.0.0-rc2", -1},
		{"11.0.0-beta", "11.0.0-rc", -1},
		{"11.0.0-rc.2", "11.0.0-rc.10", -1},
		{"11.0.0-1", "11.0.0-alpha", -1},
		{"11.0.0-rc", "11.0.0-rc.1", -1},
		{"11.0.0-rc1", "10.9.9", 1},
		{"10.0.11+build5", "10.0.11", 0},
		{"1.2.3.4", "1.2.3", 1},
	} {
		a, err := ParseVersion(c.a)
		if err != nil {
			t.Fatalf("%q: %v", c.a, err)
		}
		b, err := ParseVersion(c.b)
		if err != nil {
			t.Fatalf("%q: %v", c.b, err)
		}
		if got := a.Compare(b); got != c.want {
			t.Errorf("%s vs %s = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := b.Compare(a); got != -c.want {
			t.Errorf("%s vs %s = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestParseVersionRejects(t *testing.T) {
	for _, s := range []string{"", "unknown", "dev-main", "1.x-dev", "10.0.", ".1", "a.b", "10..1", "1.2.3 4", "10.0.11;rm",
		"1234567890.1", "1.2.3.4.5.6.7.8.9", "10.0.0-", "10.0.0-$", "<10", ">= 1"} {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("%q: expected error", s)
		}
	}
}

func TestInRange(t *testing.T) {
	for _, c := range []struct {
		rng, ver string
		in       bool
		bad      bool
	}{
		{">= 9.2.0, < 11.0.0", "10.0.11", true, false},
		{">= 9.5.4 & < 10.0.3", "10.0.2", true, false},
		{">= 9.5.4 & < 10.0.3", "10.0.3", false, false},
		{">= 9.5.4 &", "10.0.2", false, true},
		{"&", "10.0.2", false, true},
		{"all", "10.0.2", false, true},
		{">= 9.2.0, < 11.0.0", "11.0.0", false, false},
		{">= 9.2.0, < 11.0.0", "9.1.9", false, false},
		{">= 9.2.0, < 11.0.0", "9.2.0", true, false},
		{"< 10.0.9", "10.0.11", false, false}, // 10.0.9 is not newer than 10.0.11
		{"< 10.0.11", "10.0.9", true, false},
		{"<= 10.0.11", "10.0.11", true, false},
		{"> 11.0.0", "11.0.0", false, false},
		{"> 11.0.0", "11.0.1", true, false},
		{">= 11.0.0", "10.0.11", false, false},
		{">= 0.71", "10.0.11", true, false},
		{"10.0.17", "10.0.17", true, false}, // bare version
		{"10.0.17", "10.0.18", false, false},
		{"= 10.0.17", "10.0.17", true, false},
		{"< 11.0.0", "11.0.0-rc1", true, false}, // pre-release sorts before the release
		{">= 11.0.0", "11.0.0-rc1", false, false},
		{">=9.2.0,<11.0.0", "10.0.11", true, false}, // no spaces
		{"", "10.0.11", false, true},
		{"   ", "10.0.11", false, true},
		{">= 9.2.0, ", "10.0.11", false, true},
		{">= 9.2.0, < banana", "10.0.11", false, true},
		{"~> 10.0", "10.0.11", false, true},
		{">>= 1", "10.0.11", false, true},
		{">= 9.2.0 < 11.0.0", "10.0.11", false, true},
		{"affected", "10.0.11", false, true},
	} {
		v, err := ParseVersion(c.ver)
		if err != nil {
			t.Fatal(err)
		}
		in, err := InRange(c.rng, v)
		if c.bad {
			if err == nil {
				t.Errorf("%q: expected an error, got in=%v", c.rng, in)
			}
			continue
		}
		if err != nil || in != c.in {
			t.Errorf("%q @ %s = %v, %v; want %v", c.rng, c.ver, in, err, c.in)
		}
	}
}

func FuzzVersionRange(f *testing.F) {
	f.Add(">= 9.2.0, < 11.0.0", "10.0.11")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, rng, ver string) {
		v, err := ParseVersion(ver)
		if err != nil {
			return
		}
		_, _ = InRange(rng, v)
		_ = v.Compare(v)
	})
}
