package vuln

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSplitRelease(t *testing.T) {
	cases := []struct{ in, v, r string }{
		{"3.0.7-24.el9", "3.0.7", "24.el9"},
		{"1.2-3-4", "1.2-3", "4"},
		{"1.0", "1.0", ""},
		{"", "", ""},
		{"-1", "-1", ""}, // a leading hyphen is no separator
		{"1.0-", "1.0", ""},
		{"ä-ö", "ä", "ö"},
	}
	for _, tc := range cases {
		if v, r := splitRelease(tc.in); v != tc.v || r != tc.r {
			t.Errorf("%q: got %q %q, want %q %q", tc.in, v, r, tc.v, tc.r)
		}
	}
}

func TestParseModifiedShapes(t *testing.T) {
	cases := []struct {
		name, in string
		wantErr  bool
	}{
		{"null", `null`, false},
		{"empty array", `[]`, false},
		{"object instead of array", `{"a":1}`, true},
		{"string", `"x"`, true},
		{"truncated", `[{"Status":"not_affected"`, true},
		{"element is not an object", `[1]`, true},
		{"unterminated array", `[`, true},
		{"empty input", ``, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var rep Report
			err := parseModified(json.NewDecoder(strings.NewReader(tc.in)), rePkgName, &rep, resultInfo{})
			if (err != nil) != tc.wantErr {
				t.Errorf("err=%v, wantErr=%v", err, tc.wantErr)
			}
			if len(rep.Findings) != 0 {
				t.Errorf("no finding expected: %+v", rep.Findings)
			}
		})
	}
}
