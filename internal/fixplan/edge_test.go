package fixplan

import (
	"strings"
	"testing"
)

// edgeVersions are malformed, empty, huge and unicode inputs. A comparison must never panic,
// must be antisymmetric and must give the same answer every time.
var edgeVersions = []string{
	"", " ", "-", ":", "::", "1:", ":1", "-1", "1-", "~", "^", "~~", "^^", "a", "zzz", "\u00e4\u00f6\u00fc", "1.\u0661.2", "\x00", "1\x002",
	"999999999999999999999999999999.1", "0000", "0001", "1.0", "1.00", "1:1.0-1", "00:1.0", "1.0-r", "1.0-rx", "1_alpha", "1_foo", "1.2.3_p",
	strings.Repeat("9", 5000), strings.Repeat("a1.", 3000), "../../etc/passwd", "1.0; rm -rf /",
}

func TestCompareEdgeInputs(t *testing.T) {
	for _, a := range edgeVersions {
		if CompareDeb(a, a) != 0 {
			t.Errorf("%q must equal itself", short(a))
		}
		for _, b := range edgeVersions {
			x, y := CompareDeb(a, b), CompareDeb(b, a)
			if x != -y || x < -1 || x > 1 {
				t.Errorf("not antisymmetric: %q %q: %d %d", short(a), short(b), x, y)
			}
		}
	}
}

func short(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// Numbers of any length compare as numbers, not as text or as fixed-width integers.
func TestCompareHugeNumbers(t *testing.T) {
	big, bigger := strings.Repeat("9", 40), "1"+strings.Repeat("0", 40)
	if CompareDeb(big, bigger) != -1 || CompareDeb(bigger, big) != 1 {
		t.Errorf("40 digit numbers: %d", CompareDeb(big, bigger))
	}
	if CompareDeb("1.9", "1.10") != -1 {
		t.Error("1.9 < 1.10")
	}
}
