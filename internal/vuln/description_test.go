package vuln

import (
	"strings"
	"testing"
)

func TestParseResultsKeepsBoundedDescription(t *testing.T) {
	big := strings.Repeat("ä", 6000)
	raw := `{"Results":[{"Vulnerabilities":[
	 {"VulnerabilityID":"CVE-2024-1","PkgName":"a","InstalledVersion":"1.0","Status":"affected","Severity":"HIGH","Description":"Line one\u0000\nline <b>two</b>"},
	 {"VulnerabilityID":"CVE-2024-1","PkgName":"b","InstalledVersion":"1.0","Status":"affected","Severity":"HIGH","Description":"second copy"},
	 {"VulnerabilityID":"CVE-2024-2","PkgName":"a","InstalledVersion":"1.0","Status":"affected","Severity":"HIGH","Description":"` + big + `"}]}]}`
	fs, _, err := ParseResults([]byte(raw))
	if err != nil || len(fs) != 3 {
		t.Fatalf("%v %d", err, len(fs))
	}
	if fs[0].Description != "Line one line <b>two</b>" {
		t.Errorf("cleaned description %q", fs[0].Description)
	}
	if fs[1].Description != "" {
		t.Errorf("only the first finding of a CVE carries the text: %q", fs[1].Description)
	}
	if len(fs[2].Description) == 0 || len(fs[2].Description) > 4096 {
		t.Errorf("not bounded: %d bytes", len(fs[2].Description))
	}
}
