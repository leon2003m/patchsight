package vuln

import (
	"strings"
	"testing"

	"patchsight/internal/store"
)

func TestParseVector(t *testing.T) {
	long := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/" + strings.Repeat("S:U/", 100)
	for _, tc := range []struct {
		in         string
		ok         bool
		av, pr, ui string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true, "network", "none", "none"},
		{"CVSS:3.0/AV:A/AC:L/PR:L/UI:R/S:U/C:L/I:N/A:N", true, "adjacent", "low", "required"},
		{"CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", true, "local", "high", "none"},
		{"CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true, "physical", "none", "none"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", true, "network", "none", "required"},
		{"AV:N/AC:L/Au:N/C:P/I:P/A:P", true, "network", "none", "unknown"},
		{"AV:L/AC:L/Au:S/C:P/I:P/A:P", true, "local", "low", "unknown"},
		{"CVSS:3.1/AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H", true, "network", "unknown", "none"}, // PR missing
		{"CVSS:3.1/AV:X/AC:L/PR:N/UI:N", false, "", "", ""},                             // bad AV value
		{"CVSS:3.1/AC:L/PR:N/UI:N/S:U", false, "", "", ""},                              // no AV
		{"CVSS:3.1/AV:N/AV:L/PR:N/UI:N", false, "", "", ""},                             // duplicate metric
		{"CVSS:9.9/AV:N/AC:L/PR:N/UI:N", false, "", "", ""},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/<script>", false, "", "", ""},
		{"", false, "", "", ""},
		{"AV:N", false, "", "", ""},
		{long, false, "", "", ""},
	} {
		a, ok := parseVector(tc.in)
		if ok != tc.ok || (ok && (a.av != tc.av || a.pr != tc.pr || a.ui != tc.ui)) {
			t.Errorf("%q: got %+v %v, want %v %s/%s/%s", tc.in, a, ok, tc.ok, tc.av, tc.pr, tc.ui)
		}
	}
}

func TestAttackSurfaceMostExposed(t *testing.T) {
	const (
		net  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		netL = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
		loc  = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
		adj  = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
		netH = "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
		noPR = "CVSS:3.1/AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H"
	)
	for _, tc := range []struct {
		name   string
		src    map[string][]string
		av, pr string
		remote bool
	}{
		{"none", nil, "unknown", "unknown", false},
		{"only bad", map[string][]string{"nvd": {"garbage", ""}}, "unknown", "unknown", false},
		{"network beats local", map[string][]string{"nvd": {loc}, "redhat": {net}}, "network", "none", true},
		{"adjacent beats local", map[string][]string{"a": {loc}, "b": {adj}}, "adjacent", "none", false},
		{"same AV: fewer privileges", map[string][]string{"a": {netL}, "b": {net}}, "network", "none", true},
		{"same AV: unknown privileges rank as none", map[string][]string{"a": {noPR}, "b": {netH}}, "network", "unknown", false},
		{"network low priv is not remote-unauth", map[string][]string{"a": {netL, loc}}, "network", "low", false},
		{"v2 only", map[string][]string{"nvd": {"", "", "AV:N/AC:L/Au:N/C:P/I:P/A:P"}}, "network", "none", true},
		{"bad one ignored, good kept", map[string][]string{"a": {"CVSS:3.1/AV:Q"}, "b": {loc}}, "local", "low", false},
	} {
		a, remote := attackSurface(tc.src)
		if a.av != tc.av || a.pr != tc.pr || remote != tc.remote {
			t.Errorf("%s: got %+v remote=%v", tc.name, a, remote)
		}
	}
}

func TestClassifyImpact(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cwes  []string
		title string
		want  string
	}{
		{"nothing", nil, "", store.Unknown},
		{"title without hint", nil, "bash: something happens", store.Unknown},
		{"cwe os command injection", []string{"CWE-78"}, "", store.ImpactCodeExec},
		{"cwe deserialization", []string{"CWE-502"}, "", store.ImpactCodeExec},
		{"cwe authn", []string{"CWE-287"}, "", store.ImpactAuthBypass},
		{"cwe privilege mgmt", []string{"CWE-269"}, "", store.ImpactPrivesc},
		{"cwe uaf", []string{"CWE-416"}, "", store.ImpactMemCorrupt},
		{"cwe oob write", []string{"CWE-787"}, "", store.ImpactMemCorrupt},
		{"cwe oob read", []string{"CWE-125"}, "", store.ImpactInfoLeak},
		{"cwe resource", []string{"CWE-400"}, "", store.ImpactDoS},
		{"unmapped cwe", []string{"CWE-79"}, "", store.ImpactOther},
		{"worst of several cwes", []string{"CWE-400", "CWE-79", "CWE-416", "CWE-200"}, "", store.ImpactMemCorrupt},
		{"title rce", nil, "foo: Remote Code Execution in bar", store.ImpactCodeExec},
		{"title arbitrary code", nil, "allows arbitrary code to run", store.ImpactCodeExec},
		{"title command injection", nil, "command injection via name", store.ImpactCodeExec},
		{"title authn bypass", nil, "Authentication bypass in login", store.ImpactAuthBypass},
		{"title privesc", nil, "local privilege escalation via suid", store.ImpactPrivesc},
		{"title gain privileges", nil, "allows users to gain privileges", store.ImpactPrivesc},
		{"title dos", nil, "Denial of service when parsing", store.ImpactDoS},
		{"title leak", nil, "information disclosure in header", store.ImpactInfoLeak},
		{"title overflow", nil, "heap buffer overflow", store.ImpactMemCorrupt},
		{"title beats weak cwe", []string{"CWE-20"}, "remote code execution via x", store.ImpactCodeExec},
		{"cwe beats weak title", []string{"CWE-78"}, "denial of service", store.ImpactCodeExec},
		{"title and cwe: auth over privesc", nil, "authentication bypass leading to privilege escalation", store.ImpactAuthBypass},
	} {
		if got := classifyImpact(tc.cwes, tc.title); got != tc.want {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.want)
		}
	}
}

func TestCleanCWEs(t *testing.T) {
	got := cleanCWEs([]string{"CWE-79", "NVD-CWE-Other", "CWE-79", "CWE-", "cwe-1", "CWE-123456", "CWE-787", "CWE-1<b>"})
	if strings.Join(got, ",") != "CWE-79,CWE-787" {
		t.Errorf("got %v", got)
	}
	// NVD-CWE-noinfo/Other carry no information: unknown, not "other".
	if classifyImpact(cleanCWEs([]string{"NVD-CWE-noinfo"}), "") != store.Unknown {
		t.Error("noinfo CWE not unknown")
	}
}

func TestParseReportAttackFields(t *testing.T) {
	js := `{"Results":[{"Vulnerabilities":[
	 {"VulnerabilityID":"CVE-1","PkgName":"foo","InstalledVersion":"1","Status":"fixed","Severity":"HIGH","Title":"x",
	  "CweIDs":["CWE-416","bad cwe"],
	  "CVSS":{"nvd":{"V3Vector":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
	          "redhat":{"V3Vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","V40Vector":"nonsense"}}},
	 {"VulnerabilityID":"CVE-2","PkgName":"foo","InstalledVersion":"1","Status":"affected","Severity":"LOW","Title":"plain"},
	 {"VulnerabilityID":"CVE-3","PkgName":"foo","InstalledVersion":"1","Status":"affected","Severity":"LOW","Title":"Denial of service",
	  "CVSS":{"nvd":{"V2Vector":"AV:L/AC:L/Au:N/C:N/I:N/A:C","V3Vector":"CVSS:3.1/AV:Z"}}}
	]}]}`
	fs, rej, err := ParseResults([]byte(js))
	if err != nil || rej != 0 || len(fs) != 3 {
		t.Fatalf("%v %d %d", err, rej, len(fs))
	}
	if f := fs[0]; f.AttackVector != "network" || f.PrivRequired != "none" || f.UserInteraction != "none" || !f.RemoteUnauth || f.Impact != store.ImpactMemCorrupt {
		t.Errorf("CVE-1: %+v", f)
	}
	if f := fs[1]; f.AttackVector != "unknown" || f.PrivRequired != "unknown" || f.UserInteraction != "unknown" || f.RemoteUnauth || f.Impact != "unknown" {
		t.Errorf("CVE-2 (no CVSS, no CWE): %+v", f)
	}
	if f := fs[2]; f.AttackVector != "local" || f.RemoteUnauth || f.Impact != store.ImpactDoS {
		t.Errorf("CVE-3 (v3 malformed, v2 used): %+v", f)
	}
}
