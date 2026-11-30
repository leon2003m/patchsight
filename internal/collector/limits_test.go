package collector

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

const goodDpkg = "#pw-v1 dpkg\nbash\t5\tamd64\tbash\t5\n"

// A dpkg item that parsed only partly or not at all is never a clean package
// list: the item is marked unreadable/incomplete, the valid rows are kept.
func TestDpkgProblemsMarkTheItem(t *testing.T) {
	cases := []struct {
		name, val string
		pkgs      int
		marked    bool
	}{
		{"complete", goodDpkg, 1, false},
		{"one bad line", goodDpkg + "BAD LINE\n", 1, true},
		{"bad field in a row", goodDpkg + "Bash\t5\tamd64\tbash\t5\n", 1, true},
		{"header only", "#pw-v1 dpkg\n", 0, true},
		{"header only, no newline", "#pw-v1 dpkg", 0, true},
		{"too many rows (compressed)", gzWire(t, "#pw-v1 dpkg\n"+strings.Repeat("a\t1\tamd64\ta\t1\n", inventory.MaxLines+1)), 0, true},
		{"wrong header", "#pw-v2 dpkg\nbash\t5\tamd64\tbash\t5\n", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newStaleEnv(t)
			e.src.values["1-"+KeyDpkg] = tc.val
			h, s := e.run()
			if h.Packages != tc.pkgs {
				t.Errorf("packages = %d, want %d", h.Packages, tc.pkgs)
			}
			got := slices.Equal(h.TruncatedItems, []string{KeyDpkg})
			if got != tc.marked || (tc.marked && s.CoverageState != store.StateUnknown) {
				t.Errorf("marked=%v (%v), want %v; state %s", got, h.TruncatedItems, tc.marked, s.CoverageState)
			}
		})
	}
}

// Any error of the apt.upgradable item marks it; a valid empty list does not.
func TestUpgradableErrorsMarkTheItem(t *testing.T) {
	for val, marked := range map[string]bool{
		"#pw-v1 apt-upgradable\n":               false, // nothing to upgrade is normal
		"#pw-v1 apt-upgradable\nbash\t5\t6\t\n": false,
		gzWire(t, "#pw-v1 apt-upgradable\n"+strings.Repeat("a\t1\t2\t\n", inventory.MaxLines+1)): true, // too many rows
		"garbage": true,
	} {
		e := newStaleEnv(t)
		e.src.values["1-"+KeyUpgradable] = val
		h, s := e.run()
		got := slices.Equal(h.TruncatedItems, []string{KeyUpgradable})
		if got != marked || (marked && s.CoverageState != store.StateUnknown) {
			t.Errorf("%.40q: marked=%v, want %v (%v)", val, got, marked, h.TruncatedItems)
		}
	}
}

// Every error path of a coverage item leaves its state unknown, never "none found".
func TestCoverageItemErrorsAreUnknown(t *testing.T) {
	many := strings.Repeat("/opt/x\n", inventory.MaxPathRows+1)
	for key, bad := range map[string]string{
		KeyOrigin:         "#pw-v1 dpkg-origin\n@distro\tmaybe\n",
		KeyUnmanagedFiles: "#pw-v1 unmanaged-files\n" + many,
		KeyUnmanagedProcs: "#pw-v1 unmanaged-procs\n" + many,
		KeyDocker:         gzWire(t, "#pw-v1 docker\n"+strings.Repeat("c\timg\t\t\trunning\n", inventory.MaxLines+1)),
		KeyLang:           "#pw-v1 lang\n@generated\tnot-a-time\n@truncated\t0\n",
	} {
		e := newStaleEnv(t)
		e.src.values["1-"+key] = bad
		h, s := e.run()
		state := map[string]string{KeyOrigin: h.OriginState, KeyUnmanagedFiles: h.FilesState, KeyUnmanagedProcs: h.ProcsState,
			KeyDocker: h.DockerState, KeyLang: h.LangState}[key]
		if state != store.StateUnknown || s.CoverageState != store.StateUnknown {
			t.Errorf("%s: state %q / %q", key, state, s.CoverageState)
		}
	}
	// Too many language rows (a different error path of the same item).
	e := newStaleEnv(t)
	e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + e.now.Format(time.RFC3339) + "\n@truncated\t0\n" +
		strings.Repeat("pypi\tx\t1.0\t/p\t1\n", inventory.MaxLangRows+1)
	if h, _ := e.run(); h.LangState != store.StateUnknown {
		t.Errorf("lang too many rows: %q", h.LangState)
	}
}

// Case 6: the host cut its language list at the cap. Packages stay, coverage is unknown with a visible reason.
func TestLangTruncatedIsALimit(t *testing.T) {
	e := newStaleEnv(t)
	gen := e.now.Format(time.RFC3339)
	e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + gen + "\n@truncated\t1\npypi\trequests\t2.25.1\t/usr/lib/python3/dist-packages\t1\n"
	h, s := e.run()
	if h.LangState != store.StateOK || !slices.Equal(h.ScanLimits, []string{store.LimitLangTruncated}) || !h.CoverageUnknown() {
		t.Errorf("list: %+v", h.Coverage)
	}
	if s.CoverageState != store.StateUnknown || !slices.Equal(s.ScanLimits, []string{store.LimitLangTruncated}) || s.NotCovered() < 0 {
		t.Errorf("status: %+v", s)
	}
	if pk, ok, _ := e.st.HostLangPackages(context.Background(), "web1"); !ok || len(pk) != 1 {
		t.Errorf("packages must stay: %v %v", pk, ok)
	}
	// complete again: no limit
	e.src.values["1-"+KeyLang] = "#pw-v1 lang\n@generated\t" + gen + "\n@truncated\t0\n"
	if h, s := e.run(); len(h.ScanLimits) != 0 || s.CoverageState != store.StateOK {
		t.Errorf("recovered: %+v / %s", h.ScanLimits, s.CoverageState)
	}
}
