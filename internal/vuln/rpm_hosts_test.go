package vuln

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

// TestRPMRealTrivyHosts is TestRPMRealTrivy for real hosts: PW_RPM_HOSTS is a directory with <name>.rpm (the
// output of lab/agent/pw-rpm.sh) and <name>.os.json (the OS item) per host, e.g. taken from the container
// images of the distributions. It checks that the real lists parse without a rejected line, that Trivy takes
// the SBOM and detects the family PatchSight meant, and logs the number of findings. It needs PW_TRIVY_CACHE
// like TestRPMRealTrivy.
func TestRPMRealTrivyHosts(t *testing.T) {
	dir := os.Getenv("PW_RPM_HOSTS")
	cache := os.Getenv("PW_TRIVY_CACHE")
	if dir == "" || cache == "" {
		t.Skip("PW_RPM_HOSTS and PW_TRIVY_CACHE not set")
	}
	bin, err := exec.LookPath("trivy")
	if err != nil {
		t.Skip("no trivy binary")
	}
	tr := &Trivy{Binary: bin, CacheDir: cache, Timeout: 2 * time.Minute}
	files, _ := filepath.Glob(filepath.Join(dir, "*.rpm"))
	if len(files) == 0 {
		t.Fatal("no *.rpm files")
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".rpm")
		t.Run(name, func(t *testing.T) {
			raw, _ := os.ReadFile(f)
			osRaw, err := os.ReadFile(filepath.Join(dir, name+".os.json"))
			if err != nil {
				t.Fatal(err)
			}
			pk, err := inventory.ParseRpm(string(raw))
			if err != nil || pk.Rejected != 0 || len(pk.Items) == 0 {
				t.Fatalf("%v rejected=%d items=%d", err, pk.Rejected, len(pk.Items))
			}
			osInfo, err := inventory.ParseOS(string(osRaw))
			if err != nil || !osInfo.Supported() {
				t.Fatalf("%v %+v", err, osInfo)
			}
			sboms, err := BuildSBOMs(osInfo, pk.Items, nil)
			if err != nil {
				t.Fatal(err)
			}
			var rep Report
			for _, s := range sboms {
				r, err := tr.Scan(context.Background(), s)
				if err != nil {
					t.Fatal(err)
				}
				rep.merge(r)
			}
			known, _ := tr.ReleaseKnown(context.Background(), osInfo.ID, osInfo.Version)
			t.Logf("%s: %d packages, %d batches, %d findings, rejected %d, trivy family %q %q, EOSL %v, release known %v",
				name, len(pk.Items), len(sboms), len(rep.Findings), rep.Rejected, rep.OSFamily, rep.OSName, rep.EOSL, known)
			if rep.Rejected != 0 {
				t.Errorf("rejected findings: %d", rep.Rejected)
			}
			if rep.OSFamily != osInfo.ID && osInfo.ID != "sles" {
				t.Errorf("trivy detected %q for %q", rep.OSFamily, osInfo.ID)
			}
		})
	}
}
