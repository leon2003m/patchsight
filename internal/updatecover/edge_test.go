package updatecover

import (
	"slices"
	"strings"
	"testing"
)

func TestSplitFields(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   \t ", nil},
		{"web1 ansible_host=10.0.0.1", []string{"web1", "ansible_host=10.0.0.1"}},
		{`web1 note="a b c" x`, []string{"web1", `note="a b c"`, "x"}},
		{`web1 note='a # b'`, []string{"web1", `note='a # b'`}},
		{"web1 # comment", []string{"web1"}},
		{"# only comment", nil},
		{"web1#notcomment x", []string{"web1#notcomment", "x"}},
		{`web1 "unterminated quote x`, []string{"web1", `"unterminated quote x`}},
		{"w\u00e4b1 \u00fcber", []string{"w\u00e4b1", "\u00fcber"}},
	}
	for _, tc := range cases {
		if got := splitFields(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
	if firstField("") != "" || firstField(" # x") != "" || firstField("a b") != "a" {
		t.Error("firstField")
	}
}

func TestSafeToken(t *testing.T) {
	cases := map[string]string{
		"abc":                   "abc",
		"a b\tc\n":              "a?b?c?",
		"\x00\x7f":              "??",
		strings.Repeat("a", 50): strings.Repeat("a", 32),
		"":                      "",
	}
	for in, want := range cases {
		if got := safeToken(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	// Non-ASCII text never survives, whatever its length.
	if got := safeToken("\u00e4\u00f6\u2603"); strings.ContainsFunc(got, func(r rune) bool { return r > 126 }) {
		t.Errorf("unicode survived: %q", got)
	}
}

// An inventory that cannot be read must give an error, never an empty host list that
// would make every host look "not in the inventory".
func TestParseYAMLRejects(t *testing.T) {
	deep := "all:\n"
	for i := 0; i < 40; i++ {
		deep += strings.Repeat(" ", 4*i+2) + "children:\n" + strings.Repeat(" ", 4*i+4) + "g" + strings.Repeat("x", i) + ":\n"
	}
	cases := []struct {
		name, in string
		bad      bool
	}{
		{"valid", "all:\n  hosts:\n    web1:\n    web2:\n      ansible_host: 10.0.0.2\n", false},
		{"children", "all:\n  children:\n    g:\n      hosts:\n        a:\n", false},
		{"empty", "", false},
		{"not yaml", "all: [unclosed", true},
		{"group is a list", "all:\n  - a\n  - b\n", true},
		{"hosts is a list", "all:\n  hosts:\n    - a\n", true},
		{"children is a list", "all:\n  children:\n    - a\n", true},
		{"too deep", deep, true},
		{"too many ranges", "all:\n  hosts:\n    h[1:2]-[1:2]-[1:2]-[1:2]-[1:2]:\n", true},
		{"huge", "all:\n  hosts:\n" + strings.Repeat("    h:\n", 1<<20), true},
		{"unicode host", "all:\n  hosts:\n    w\u00e4b1:\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inv, err := ParseYAML(tc.in)
			if (err != nil) != tc.bad {
				t.Fatalf("err=%v, want error=%v", err, tc.bad)
			}
			if tc.name == "valid" && !slices.Contains(inv.Hosts(), "web1") {
				t.Errorf("hosts %v", inv.Hosts())
			}
		})
	}
}
