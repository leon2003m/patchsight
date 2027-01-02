package vuln

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// TestIntegrationAgainstRootfs runs the real trivy. It is skipped unless
// PW_ITEST_DIR is set; lab/scripts/trivy-integration.sh prepares the directory
// and runs it. For every <host>.dpkg / <host>.os pair (the exact items
// Zabbix collects) it scans the SBOM built by BuildSBOM and compares the CVE
// IDs with <host>.rootfs.json, the report of `trivy rootfs` on the same host.
func TestIntegrationAgainstRootfs(t *testing.T) {
	dir := os.Getenv("PW_ITEST_DIR")
	if dir == "" {
		t.Skip("PW_ITEST_DIR not set (see lab/scripts/trivy-integration.sh)")
	}
	tr := &Trivy{Binary: filepath.Join(dir, "trivy"), CacheDir: filepath.Join(dir, "cache"), Timeout: 2 * time.Minute}
	if st := tr.DBStatus(); !st.Present {
		t.Fatal("trivy DB missing in the cache dir")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.dpkg"))
	if len(files) == 0 {
		t.Fatal("no *.dpkg files")
	}
	for _, f := range files {
		name := f[:len(f)-len(".dpkg")]
		t.Run(filepath.Base(name), func(t *testing.T) {
			dpkg, err := os.ReadFile(f)
			must(t, err)
			osRaw, err := os.ReadFile(name + ".os")
			must(t, err)
			pkgs, err := inventory.ParseDpkg(string(dpkg))
			must(t, err)
			osInfo, err := inventory.ParseOS(string(osRaw))
			must(t, err)
			sbom, err := BuildSBOM(osInfo, pkgs.Items, nil)
			must(t, err)
			rep, err := tr.Scan(context.Background(), sbom)
			got := rep.Findings
			must(t, err)
			want := rootfsIDs(t, name+".rootfs.json")
			have := map[string]bool{}
			for _, f := range got {
				have[f.VulnID] = true
			}
			missing, extra := 0, 0
			for id := range want {
				if !have[id] {
					missing++
				}
			}
			for id := range have {
				if !want[id] {
					extra++
				}
			}
			recall := 100 * float64(len(want)-missing) / float64(max(1, len(want)))
			t.Logf("%s %s %s: rootfs=%d sbom=%d recall=%.1f%% missing=%d extra=%d",
				osInfo.ID, osInfo.Version, filepath.Base(name), len(want), len(have), recall, missing, extra)
			if len(want) == 0 || recall < 95 || extra*20 > len(want) {
				t.Errorf("accuracy too low")
			}
		})
	}
}

func rootfsIDs(t *testing.T, path string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	var rep struct {
		Results []struct {
			Vulnerabilities []struct{ VulnerabilityID string }
		}
	}
	must(t, json.Unmarshal(b, &rep))
	ids := map[string]bool{}
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			ids[v.VulnerabilityID] = true
		}
	}
	return ids
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
