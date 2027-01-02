package vuln

import (
	"strings"
	"testing"
	"unicode/utf8"

	"patchsight/internal/store"
)

func TestEcosystemOf(t *testing.T) {
	lang := resultInfo{class: "lang-pkgs", typ: "jar"}
	os := resultInfo{class: "os-pkgs", typ: "debian"}
	cases := []struct {
		name, purl string
		res        resultInfo
		want       string
	}{
		{"pypi purl", "pkg:pypi/django@4.2", os, store.EcoPyPI},
		{"npm purl", "pkg:npm/%40a/b@1", os, store.EcoNPM},
		{"composer", "pkg:composer/a/b@1", lang, store.EcoComposer},
		{"cargo", "pkg:cargo/x@1", lang, store.EcoCargo},
		{"golang", "pkg:golang/x/y@1", lang, store.EcoGolang},
		{"maven", "pkg:maven/a/b@1", lang, store.EcoMaven},
		{"os package without purl", "", os, store.EcoOS},
		{"os class with an unknown purl type stays deb", "pkg:foo/x@1", os, store.EcoOS},
		{"lang package with an unknown type keeps the type", "pkg:nuget/x@1", lang, "nuget"},
		{"lang, no purl: the result type", "", resultInfo{class: "lang-pkgs", typ: "GemSpec"}, "gemspec"},
		{"lang, no purl, no type", "", resultInfo{class: "lang-pkgs"}, "lang"},
		{"lang, deb purl keeps the strict OS checks", "pkg:deb/debian/x@1", lang, store.EcoOS},
		{"lang, purl type that is not a name", "pkg:Bad Type!/x@1", lang, "lang"},
		{"lang, huge type", "pkg:" + strings.Repeat("a", 100) + "/x", lang, "lang"},
		{"lang, unicode type", "pkg:ä/x", lang, "lang"},
		{"lang, empty purl type", "pkg:/x", resultInfo{class: "lang-pkgs", typ: "cocoapods"}, "cocoapods"},
	}
	for _, tc := range cases {
		if got := ecosystemOf(tc.purl, tc.res); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestFixedVersionsList(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"1.2.3-1", true},
		{"1.2.3-1, 1.4.0-2+deb12u1", true},
		{"1:2.0~rc1-1, 3.0", true},
		{"", false},                       // an empty element is not a version
		{"1.0,2.0", false},                // no space: not a valid list separator and "," is no version character
		{"1.0, ", false},                  // trailing empty element
		{"1.0, bad version", false},       // one bad element rejects the whole value
		{"1.0\n", false},                  // a trailing newline must not slip through
		{"ä1.0", false},                   // unicode
		{"1.0; DROP", false},              // injection characters
		{strings.Repeat("1", 257), false}, // over the field limit
		{strings.Repeat("1", 256), true},
	}
	for _, tc := range cases {
		if got := fixedVersions(tc.in, reVersion); got != tc.want {
			t.Errorf("%q: got %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCleanText(t *testing.T) {
	if got := cleanTarget("a\x00b\tc\xffd\u2028e"); strings.ContainsAny(got, "\x00\t") || !utf8.ValidString(got) {
		t.Errorf("cleanTarget kept control or invalid bytes: %q", got)
	}
	if got := cleanTarget(strings.Repeat("ä", 400)); len(got) > maxPathBytes || !utf8.ValidString(got) {
		t.Errorf("cleanTarget must cut on a rune boundary: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
	if got := cleanTarget("usr/lib/über.jar"); got != "usr/lib/über.jar" {
		t.Errorf("a normal unicode path must stay: %q", got)
	}
	got := cleanTitle("  a\x00b\xffc\n" + strings.Repeat("ä", 500))
	if utf8.RuneCountInString(got) > maxTitleRunes || strings.ContainsAny(got, "\x00\n") || !utf8.ValidString(got) {
		t.Errorf("cleanTitle: %d runes %q", utf8.RuneCountInString(got), got[:10])
	}
	if cleanTitle("") != "" || cleanTitle("  \t ") != "" {
		t.Error("an empty or blank title stays empty")
	}
}

func TestCleanURL(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"https://avd.aquasec.com/nvd/cve-2024-1", "https://avd.aquasec.com/nvd/cve-2024-1"},
		{"http://x.test/a?b=c", "http://x.test/a?b=c"},
		{"javascript:alert(1)", ""},
		{"ftp://x.test/", ""},
		{"HTTPS://x.test/", ""},
		{"https://x.test/a b", ""},
		{"https://x.test/\"onload=", ""},
		{"https://x.test/<script>", ""},
		{"https://x.test/\\evil", ""},
		{"https://x.test/ä", ""},
		{"https://x.test/\x7f", ""},
		{"https://x.test/" + strings.Repeat("a", 300), ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := cleanURL(tc.in); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A finding that fails validation is dropped from the list, but it is counted: the report must
// never look clean when entries were thrown away.
func TestAddVulnRejectionIsCounted(t *testing.T) {
	good := trivyVuln{VulnerabilityID: "CVE-2024-0001", PkgName: "openssl", InstalledVersion: "3.0.7-1", FixedVersion: "3.0.8-1", Status: "fixed", Severity: "high"}
	cases := []struct {
		name string
		mod  func(v *trivyVuln)
		ok   bool
	}{
		{"good", func(v *trivyVuln) {}, true},
		{"no fix is fine", func(v *trivyVuln) { v.FixedVersion = "" }, true},
		{"several fixes", func(v *trivyVuln) { v.FixedVersion = "3.0.8-1, 3.1.1-2" }, true},
		{"empty id", func(v *trivyVuln) { v.VulnerabilityID = "" }, false},
		{"id with space", func(v *trivyVuln) { v.VulnerabilityID = "CVE 1" }, false},
		{"long id", func(v *trivyVuln) { v.VulnerabilityID = "CVE-" + strings.Repeat("1", 70) }, false},
		{"empty package", func(v *trivyVuln) { v.PkgName = "" }, false},
		{"unicode package", func(v *trivyVuln) { v.PkgName = "opénssl" }, false},
		{"package with newline", func(v *trivyVuln) { v.PkgName = "openssl\n" }, false},
		{"empty installed version", func(v *trivyVuln) { v.InstalledVersion = "" }, false},
		{"huge installed version", func(v *trivyVuln) { v.InstalledVersion = strings.Repeat("1", 300) }, false},
		{"bad fixed version", func(v *trivyVuln) { v.FixedVersion = "3.0 8" }, false},
		{"bad status", func(v *trivyVuln) { v.Status = "Fixed!" }, false},
		{"empty status", func(v *trivyVuln) { v.Status = "" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := good
			tc.mod(&v)
			var rep Report
			addVuln(&rep, &v, rePkgName, resultInfo{class: "os-pkgs", typ: "debian"})
			if tc.ok && (len(rep.Findings) != 1 || rep.Rejected != 0) {
				t.Errorf("must be kept: %d findings, %d rejected", len(rep.Findings), rep.Rejected)
			}
			if !tc.ok && (len(rep.Findings) != 0 || rep.Rejected != 1) {
				t.Errorf("must be counted as rejected: %d findings, %d rejected", len(rep.Findings), rep.Rejected)
			}
		})
	}
	// An unknown severity is kept as UNKNOWN, never dropped or lowered.
	v := good
	v.Severity = "catastrophic"
	var rep Report
	addVuln(&rep, &v, rePkgName, resultInfo{class: "os-pkgs"})
	if len(rep.Findings) != 1 || rep.Findings[0].Severity != "UNKNOWN" {
		t.Errorf("unknown severity: %+v", rep.Findings)
	}
}

// The findings cap marks the report as capped instead of silently stopping.
func TestAddVulnCap(t *testing.T) {
	rep := Report{Findings: make([]store.Finding, MaxFindings)}
	v := trivyVuln{VulnerabilityID: "CVE-1", PkgName: "a", InstalledVersion: "1", Status: "affected"}
	addVuln(&rep, &v, rePkgName, resultInfo{})
	if !rep.Capped || len(rep.Findings) != MaxFindings {
		t.Errorf("capped=%v len=%d", rep.Capped, len(rep.Findings))
	}
}

// "os" is reserved for OS packages: a language result of that name is not one, so the release canary
// still runs and the finding keeps its location.
func TestLanguageResultNamedOSIsNotAnOSFinding(t *testing.T) {
	t.Parallel()
	for _, purl := range []string{"", "pkg:os/x@1"} {
		eco := ecosystemOf(purl, resultInfo{target: "app/x", class: "lang-pkgs", typ: "OS"})
		if eco == store.EcoOS || hasOSFinding([]store.Finding{{Ecosystem: eco}}) || pathOf(eco, "app/x") != "app/x" {
			t.Errorf("purl %q: ecosystem %q", purl, eco)
		}
	}
}
