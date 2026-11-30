package vuln

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/store"
)

const vexReport = `{"Metadata":{"OS":{"Family":"debian","Name":"12"}},"Results":[{"Target":"t","Vulnerabilities":[
 {"VulnerabilityID":"CVE-2024-0001","PkgName":"libx","InstalledVersion":"1.0-1","Status":"affected","Severity":"HIGH","PkgIdentifier":{"PURL":"pkg:deb/debian/libx@1.0-1"}}],
 "ExperimentalModifiedFindings":[
 {"Type":"vulnerability","Status":"not_affected","Statement":"vulnerable_code_not_in_execute_path","Source":"https://vex.example/doc.json",
  "Finding":{"VulnerabilityID":"CVE-2024-0002","PkgName":"liby","InstalledVersion":"2.0-1","Status":"affected","Severity":"CRITICAL","PkgIdentifier":{"PURL":"pkg:deb/debian/liby@2.0-1"}}},
 {"Type":"vulnerability","Status":"fixed","Statement":"patched\u0000\u001b[31m` + "TEXT" + `","Source":"javascript:alert(1)",
  "Finding":{"VulnerabilityID":"CVE-2024-0003","PkgName":"libz","InstalledVersion":"3.0-1","Status":"affected","Severity":"LOW"}},
 {"Type":"vulnerability","Status":"under_investigation","Statement":"looking","Source":"VEX Hub",
  "Finding":{"VulnerabilityID":"CVE-2024-0004","PkgName":"libw","InstalledVersion":"4.0-1","Status":"affected","Severity":"LOW"}},
 {"Type":"vulnerability","Status":"ignored","Statement":"","Source":".trivyignore",
  "Finding":{"VulnerabilityID":"CVE-2024-0005","PkgName":"libv","InstalledVersion":"5.0-1","Status":"affected","Severity":"LOW"}},
 {"Type":"misconfiguration","Status":"not_affected","Statement":"x","Source":"y","Finding":{"VulnerabilityID":"AVD-1"}},
 {"Type":"vulnerability","Status":"not_affected","Statement":"x","Source":"y","Finding":{"VulnerabilityID":"not an id!","PkgName":"liby","InstalledVersion":"2.0-1","Status":"affected"}}
 ]}]}`

func TestParseModifiedFindingsOnlyWithVEX(t *testing.T) {
	rep, err := parseReportStreamVEX(strings.NewReader(vexReport), reImagePkg, true)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]store.Finding{}
	for _, f := range rep.Findings {
		by[f.VulnID] = f
	}
	if len(rep.Findings) != 4 || rep.Rejected != 1 {
		t.Fatalf("findings %d rejected %d", len(rep.Findings), rep.Rejected)
	}
	if f := by["CVE-2024-0001"]; f.VexStatus != "" {
		t.Errorf("an ordinary finding has no statement: %+v", f)
	}
	f := by["CVE-2024-0002"]
	if f.VexStatus != store.VexNotAffected || f.VexStatement != "vulnerable_code_not_in_execute_path" || f.VexURL != "https://vex.example/doc.json" || f.Severity != "CRITICAL" {
		t.Errorf("not_affected: %+v", f)
	}
	f = by["CVE-2024-0003"]
	if f.VexStatus != store.VexFixed || f.VexURL != "" || strings.ContainsAny(f.VexStatement, "\x00\x1b") {
		t.Errorf("hostile text: %+v", f)
	}
	if by["CVE-2024-0004"].VexStatus != store.VexInvestigate {
		t.Errorf("display only status is kept: %+v", by["CVE-2024-0004"])
	}
	if _, ok := by["CVE-2024-0005"]; ok {
		t.Error("an ignore-file entry is not a maintainer statement")
	}
	// without VEX the suppressed findings are not read at all (today's behaviour)
	rep, err = parseReportStream(strings.NewReader(vexReport), reImagePkg)
	if err != nil || len(rep.Findings) != 1 {
		t.Errorf("vex off: %d %v", len(rep.Findings), err)
	}
}

func TestScanImageVEXArgs(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	cfgFile := filepath.Join(dir, "cfg")
	rep := filepath.Join(dir, "report.json")
	if err := os.WriteFile(rep, []byte(vexReport), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := fakeTrivy(t, `printf '%s\n' "$@" > `+argsFile+`
cat "$HOME/.trivy/vex/repository.yaml" > `+cfgFile+` 2>/dev/null
cat `+rep)
	tr := &Trivy{Binary: bin, CacheDir: "/cache/x", Timeout: 10 * time.Second}

	// off (default): no VEX flag, no repository config, suppressed findings ignored
	got, err := tr.ScanImage(context.Background(), testRef, ImageAuth{})
	if err != nil || len(got.Findings) != 1 {
		t.Fatalf("off: %d %v", len(got.Findings), err)
	}
	args, _ := os.ReadFile(argsFile)
	if strings.Contains(string(args), "--vex") || strings.Contains(string(args), "--show-suppressed") {
		t.Errorf("VEX flags with the feature off:\n%s", args)
	}
	if _, err := os.Stat(cfgFile); err == nil {
		if b, _ := os.ReadFile(cfgFile); len(b) > 0 {
			t.Errorf("repository config written with the feature off: %s", b)
		}
	}

	// on, both sources
	tr.VEX = VEXOptions{Enabled: true, OCI: true, Repo: true, RepoURLs: []string{"https://vex.example/hub"}}
	got, err = tr.ScanImage(context.Background(), testRef, ImageAuth{})
	if err != nil || len(got.Findings) != 4 {
		t.Fatalf("on: %d %v", len(got.Findings), err)
	}
	args, _ = os.ReadFile(argsFile)
	want := "\n--vex\noci\n--vex\nrepo\n--skip-vex-repo-update\n--show-suppressed\n"
	if !strings.Contains("\n"+string(args), want) {
		t.Errorf("argv lacks %q:\n%s", want, args)
	}
	cfg, _ := os.ReadFile(cfgFile)
	if !strings.Contains(string(cfg), `url: "https://vex.example/hub"`) {
		t.Errorf("repository config: %q", cfg)
	}

	// on, oci only: no repo flag and no repository config
	_ = os.Remove(cfgFile)
	tr.VEX = VEXOptions{Enabled: true, OCI: true}
	if _, err := tr.ScanImage(context.Background(), testRef, ImageAuth{}); err != nil {
		t.Fatal(err)
	}
	args, _ = os.ReadFile(argsFile)
	if strings.Contains(string(args), "repo") || !strings.Contains(string(args), "--show-suppressed") {
		t.Errorf("oci only:\n%s", args)
	}
}

func TestVEXOptionsArgsOff(t *testing.T) {
	if a := (VEXOptions{}).Args(); a != nil {
		t.Errorf("%v", a)
	}
	if a := (VEXOptions{Enabled: true}).Args(); a != nil {
		t.Errorf("no source: %v", a)
	}
}
