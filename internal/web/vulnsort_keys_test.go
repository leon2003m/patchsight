package web

import (
	"strings"
	"testing"
)

// The headers that have a stored value to order by are sort links in both tables;
// an unknown key is the default order.
func TestVulnsSortKeyHeaders(t *testing.T) {
	t.Parallel()
	e := locationEnv(t)
	for _, tc := range []struct {
		path string
		keys []string
	}{
		{"/vulns", []string{"id", "priority", "severity", "whynow", "hosts", "findings", "pkgs", "fix", "vendor"}},
		{"/vulns?view=findings", []string{"id", "priority", "severity", "host", "package", "fix", "whynow", "attack", "vex", "seen", "status"}},
	} {
		b := do(e, "GET", tc.path, viewer, nil).Body.String()
		for _, k := range tc.keys {
			if !strings.Contains(b, "sort="+k) {
				t.Errorf("%s: no sort link for %q", tc.path, k)
			}
		}
		sep := "?"
		if strings.Contains(tc.path, "?") {
			sep = "&"
		}
		def := plainHeads(b)
		for _, k := range tc.keys {
			for _, dir := range []string{"asc", "desc"} {
				if w := do(e, "GET", tc.path+sep+"sort="+k+"&dir="+dir, viewer, nil); w.Code != 200 {
					t.Errorf("%s sort %s %s: %d", tc.path, k, dir, w.Code)
				}
			}
		}
		unknown := do(e, "GET", tc.path+sep+"sort=no-such-key&dir=desc", viewer, nil).Body.String()
		if plainHeads(unknown) != def || strings.Contains(unknown, `aria-sort="`) {
			t.Errorf("%s: an unknown sort key changed the page", tc.path)
		}
	}
}
