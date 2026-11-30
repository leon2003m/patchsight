package vuln

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// kernelHost is a Debian 12 host like the real big ones: a base system plus
// several kernel generations kept by apt (image, headers, headers-common),
// all built from the source package "linux".
func kernelHost(base []inventory.Package, kernels int) []inventory.Package {
	pkgs := append([]inventory.Package(nil), base...)
	for i := 0; i < kernels; i++ {
		abi := 20 + i*2
		ver := fmt.Sprintf("6.1.%d-1", 90+i*10)
		for _, n := range []string{
			fmt.Sprintf("linux-image-6.1.0-%d-amd64", abi),
			fmt.Sprintf("linux-headers-6.1.0-%d-amd64", abi),
			fmt.Sprintf("linux-headers-6.1.0-%d-common", abi),
		} {
			arch := "amd64"
			if strings.HasSuffix(n, "-common") {
				arch = "all"
			}
			pkgs = append(pkgs, inventory.Package{Name: n, Version: ver, Arch: arch, SourceName: "linux", SourceVersion: ver})
		}
	}
	return pkgs
}

// TestDumpKernelHostSBOM writes the SBOM of kernelHost to PW_BIGHOST_OUT (reproduction helper).
func TestDumpKernelHostSBOM(t *testing.T) {
	out := os.Getenv("PW_BIGHOST_OUT")
	if out == "" {
		t.Skip("PW_BIGHOST_OUT not set")
	}
	n := 4
	fmt.Sscan(os.Getenv("PW_BIGHOST_KERNELS"), &n)
	sbom, err := BuildSBOM(inventory.OS{ID: "debian", Version: "12"}, kernelHost(baseFromEnv(t), n), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Clean(out), sbom, 0o600); err != nil {
		t.Fatal(err)
	}
}

func baseFromEnv(t *testing.T) []inventory.Package {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("PW_BIGHOST_BASE"))
	if err != nil {
		t.Fatal(err)
	}
	var pkgs []inventory.Package
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Split(l, "\t")
		if len(f) == 5 {
			pkgs = append(pkgs, inventory.Package{Name: f[0], Version: f[1], Arch: f[2], SourceName: f[3], SourceVersion: f[4]})
		}
	}
	return pkgs
}

// TestIntegrationBigHost runs the REAL trivy (PW_ITEST_DIR, see
// lab/scripts/trivy-limits.sh) on a Debian 12 host with several kept kernels:
// 12 kernel packages match ~100000 CVEs, ~500 MB of trivy JSON and ~4 GB of
// trivy RSS in one SBOM. It must scan completely, in batches, with a bounded
// trivy peak RSS. PW_ITEST_BASE is the host's dpkg list (pw-dpkg.sh output).
func TestIntegrationBigHost(t *testing.T) {
	dir := os.Getenv("PW_ITEST_DIR")
	base := os.Getenv("PW_ITEST_BASE")
	if dir == "" || base == "" {
		t.Skip("PW_ITEST_DIR / PW_ITEST_BASE not set (see lab/scripts/trivy-limits.sh)")
	}
	t.Setenv("PW_BIGHOST_BASE", base)
	pkgs := kernelHost(baseFromEnv(t), 4)
	tr := &Trivy{Binary: filepath.Join(dir, "trivy"), CacheDir: filepath.Join(dir, "cache"), Timeout: 2 * time.Minute}
	st, err := store.Open(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d12 := inventory.OS{ID: "debian", Version: "12"}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "big", ZabbixID: "1", OS: d12, Packages: pkgs}}); err != nil {
		t.Fatal(err)
	}
	sc := &Scanner{Engine: tr, Store: st, Interval: time.Hour, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	start := time.Now()
	sc.Once(ctx)
	took := time.Since(start)
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &ru); err != nil {
		t.Fatal(err)
	}
	ss, _, _ := st.GetScanState(ctx, "big")
	hs, _ := st.HostStatus(ctx)
	total := hs[0].Findings.Critical + hs[0].Findings.High + hs[0].Findings.Medium + hs[0].Findings.Low + hs[0].Findings.Unknown
	t.Logf("packages=%d findings=%d took=%s trivy peak RSS=%d MB limits=%v err=%q", len(pkgs), total, took.Round(time.Millisecond), ru.Maxrss/1024, ss.Limits, ss.Error)
	if !ss.OK || ss.Error != "" || len(ss.Limits) != 0 {
		t.Fatalf("scan not clean: %+v", ss)
	}
	// Counts are grouped per source build (docs/KERNEL-NOISE.md): Trivy matches
	// ~94000 rows for the 4 kernels x 3 binaries, i.e. ~31000 grouped findings.
	if total < 30000 {
		t.Errorf("only %d grouped findings: 4 kernel builds match ~31000", total)
	}
	if ru.Maxrss/1024 > 1024 {
		t.Errorf("trivy peak RSS %d MB, want below 1 GB", ru.Maxrss/1024)
	}
	if took > 2*time.Minute {
		t.Errorf("took %s", took)
	}
}
