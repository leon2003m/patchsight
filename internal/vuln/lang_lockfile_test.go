package vuln

import (
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestLangPURLLockfileEcosystems(t *testing.T) {
	for _, c := range []struct {
		eco, name, ver, want string
	}{
		{inventory.EcoCargo, "serde", "1.0.150", "pkg:cargo/serde@1.0.150"},
		{inventory.EcoGolang, "github.com/gin-gonic/gin", "v1.9.0", "pkg:golang/github.com/gin-gonic/gin@v1.9.0"},
		{inventory.EcoGolang, "github.com/foo/Bar", "v2.0.0+incompatible", "pkg:golang/github.com/foo/Bar@v2.0.0%2Bincompatible"},
		{inventory.EcoMaven, "org.apache.logging.log4j:log4j-core", "2.14.1", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
		{inventory.EcoMaven, "nocolon", "1.0", ""},
		// the "not scanned" marker has no version to ask about
		{inventory.EcoCargo, inventory.UnparsedName, inventory.VersionUnknown, ""},
		{inventory.EcoGolang, inventory.UnparsedName, inventory.VersionUnknown, ""},
		{inventory.EcoMaven, inventory.UnparsedName, inventory.VersionUnknown, ""},
	} {
		got := langPURL(inventory.LangPackage{Ecosystem: c.eco, Name: c.name, Version: c.ver})
		if got != c.want {
			t.Errorf("%s %s@%s: got %q, want %q", c.eco, c.name, c.ver, got, c.want)
		}
	}
}

func TestSBOMLockfileEcosystems(t *testing.T) {
	b, err := buildSBOM(inventory.OS{ID: "debian", Version: "12"}, nil, []inventory.LangPackage{
		{Ecosystem: inventory.EcoCargo, Name: "serde", Version: "1.0.150", Path: "/a"},
		{Ecosystem: inventory.EcoGolang, Name: "golang.org/x/net", Version: "v0.10.0", Path: "/a"},
		{Ecosystem: inventory.EcoMaven, Name: "org.slf4j:slf4j-api", Version: "1.7.30", Path: "/a"},
		{Ecosystem: inventory.EcoMaven, Name: inventory.UnparsedName, Version: inventory.VersionUnknown, Path: "/b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"pkg:cargo/serde@1.0.150", "pkg:golang/golang.org/x/net@v0.10.0", "pkg:maven/org.slf4j/slf4j-api@1.7.30"} {
		if !strings.Contains(s, want) {
			t.Errorf("SBOM lacks %s: %s", want, s)
		}
	}
	if strings.Contains(s, "unparsed") {
		t.Errorf("the not-scanned marker must not be matched: %s", s)
	}
	// the marker does not change what Trivy is asked about, a real package does
	pk := []inventory.LangPackage{{Ecosystem: inventory.EcoCargo, Name: "serde", Version: "1.0.150"}}
	os := inventory.OS{ID: "debian", Version: "12"}
	if InputHash(os, nil, pk) == InputHash(os, nil, append(pk, inventory.LangPackage{Ecosystem: inventory.EcoCargo, Name: "rand", Version: "0.8.5"})) {
		t.Error("input hash ignores a cargo package")
	}
}

func TestParseResultsLockfileEcosystems(t *testing.T) {
	raw := []byte(`{"Results":[
	 {"Target":"Cargo","Class":"lang-pkgs","Type":"cargo","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2023-0001","PkgName":"serde","InstalledVersion":"1.0.150","FixedVersion":"1.0.151","Status":"fixed","Severity":"HIGH",
	   "PkgIdentifier":{"PURL":"pkg:cargo/serde@1.0.150"}}]},
	 {"Target":"Go","Class":"lang-pkgs","Type":"gomod","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2023-0002","PkgName":"github.com/gin-gonic/gin","InstalledVersion":"v1.9.0","FixedVersion":"v1.9.1","Status":"fixed","Severity":"HIGH",
	   "PkgIdentifier":{"PURL":"pkg:golang/github.com/gin-gonic/gin@v1.9.0"}}]},
	 {"Target":"Java","Class":"lang-pkgs","Type":"pom","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-2021-44228","PkgName":"org.apache.logging.log4j:log4j-core","InstalledVersion":"2.14.1","FixedVersion":"2.15.0","Status":"fixed","Severity":"CRITICAL",
	   "PkgIdentifier":{"PURL":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},
	  {"VulnerabilityID":"CVE-X","PkgName":"bad:name:x","InstalledVersion":"1.0","Status":"fixed","Severity":"LOW",
	   "PkgIdentifier":{"PURL":"pkg:maven/a/b@1.0"}}]}]}`)
	fs, rejected, err := ParseResults(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 || rejected != 1 {
		t.Fatalf("got %d findings, %d rejected: %+v", len(fs), rejected, fs)
	}
	for i, eco := range []string{store.EcoCargo, store.EcoGolang, store.EcoMaven} {
		if fs[i].Ecosystem != eco {
			t.Errorf("finding %d: ecosystem %q, want %q", i, fs[i].Ecosystem, eco)
		}
	}
}

func TestSetLangPathsLockfileEcosystems(t *testing.T) {
	fs := []store.Finding{
		{Ecosystem: store.EcoGolang, Pkg: "github.com/foo/Bar", Installed: "v2.0.0"},
		{Ecosystem: store.EcoMaven, Pkg: "org.x:lib", Installed: "1.0"},
	}
	setLangPaths(fs, []inventory.LangPackage{
		{Ecosystem: inventory.EcoGolang, Name: "github.com/foo/Bar", Version: "v2.0.0", Path: "/opt/app/go.mod"},
		{Ecosystem: inventory.EcoMaven, Name: "org.x:lib", Version: "1.0", Path: "/opt/app/lib.jar"},
	})
	if fs[0].Path != "/opt/app/go.mod" || fs[1].Path != "/opt/app/lib.jar" {
		t.Fatalf("%+v", fs)
	}
}

// The main module of a Go program is matched like a dependency (the purl names the module), but only with a release version:
// a pseudo version (a bare source tree) and "unknown" name no release.
func TestSBOMGoMainModule(t *testing.T) {
	lang := []inventory.LangPackage{
		{Ecosystem: inventory.EcoGolang, Name: "github.com/AdguardTeam/AdGuardHome", Version: "v0.107.52", Path: "/opt/a/a", Main: true},
		{Ecosystem: inventory.EcoGolang, Name: "example.com/rev", Version: "v0.0.0-20240506070809-0123456789ab", Path: "/opt/r/r", Main: true},
		{Ecosystem: inventory.EcoGolang, Name: "example.com/none", Version: inventory.VersionUnknown, Path: "/opt/n/n", Main: true},
		// a dependency with a pseudo version is still matched: it is what the build used
		{Ecosystem: inventory.EcoGolang, Name: "example.com/dep", Version: "v0.0.0-20240506070809-0123456789ab", Path: "/opt/a/a"},
	}
	b, err := buildSBOM(inventory.OS{ID: "debian", Version: "12"}, nil, lang)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{"pkg:golang/github.com/AdguardTeam/AdGuardHome@v0.107.52", "pkg:golang/example.com/dep@v0.0.0-20240506070809-0123456789ab"} {
		if !strings.Contains(s, want) {
			t.Errorf("SBOM lacks %s", want)
		}
	}
	for _, not := range []string{"example.com/rev", "example.com/none"} {
		if strings.Contains(s, not) {
			t.Errorf("SBOM holds %s, which names no release: %s", not, s)
		}
	}
}
