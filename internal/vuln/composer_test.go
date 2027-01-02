package vuln

import (
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func TestParseResultsComposer(t *testing.T) {
	raw := []byte(`{"Results":[
	 {"Target":"PHP","Class":"lang-pkgs","Type":"composer-vendor","Vulnerabilities":[
	  {"VulnerabilityID":"GHSA-xxxx-yyyy-zzzz","PkgName":"glpi/glpi","InstalledVersion":"10.0.10","FixedVersion":"10.0.11","Status":"fixed","Severity":"HIGH",
	   "PkgIdentifier":{"PURL":"pkg:composer/glpi/glpi@10.0.10"}}]}]}`)
	fs, rejected, err := ParseResults(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || rejected != 0 || fs[0].Ecosystem != "composer" || fs[0].Pkg != "glpi/glpi" {
		t.Fatalf("got %d findings, %d rejected: %+v", len(fs), rejected, fs)
	}
}

func TestBuildSBOMComposer(t *testing.T) {
	lang := []inventory.LangPackage{
		{Ecosystem: "composer", Name: "glpi/glpi", Version: "10.0.10", Path: "/var/www/glpi/vendor/composer/installed.php", Count: 1},
		{Ecosystem: "composer", Name: "monolog/monolog", Version: "2.8.0", Path: "/var/www/glpi/vendor/composer/installed.json", Count: 1},
		{Ecosystem: "composer", Name: "acme/shop", Version: "unknown", Path: "/var/www/shop/vendor/composer/installed.php", Count: 1},
	}
	b, err := BuildSBOM(inventory.OS{ID: "debian", Version: "12"}, nil, lang)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"pkg:composer/glpi/glpi@10.0.10"`) || !strings.Contains(s, `"pkg:composer/monolog/monolog@2.8.0"`) {
		t.Errorf("composer packages missing from the SBOM: %s", s)
	}
	if strings.Contains(s, "acme") {
		t.Errorf("an application without a version must not be put into the SBOM: %s", s)
	}
}
