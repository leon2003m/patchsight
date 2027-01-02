package vuln

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// TestIntegrationScanLimits runs the REAL trivy and its DB (PW_ITEST_DIR, see
// lab/scripts/trivy-limits.sh) and proves the facts the scan limits rest on:
//   - end-of-life releases carry Metadata.OS.EOSL and still report some findings,
//   - a release the DB does not know reports nothing, with no flag at all, and
//     only the release canary tells it from a clean host,
//   - the whole scanner loop turns both into a limit on the host.
func TestIntegrationScanLimits(t *testing.T) {
	dir := os.Getenv("PW_ITEST_DIR")
	if dir == "" {
		t.Skip("PW_ITEST_DIR not set (see lab/scripts/trivy-limits.sh)")
	}
	tr := &Trivy{Binary: filepath.Join(dir, "trivy"), CacheDir: filepath.Join(dir, "cache"), Timeout: 2 * time.Minute}
	if st := tr.DBStatus(); !st.Present {
		t.Fatal("trivy DB missing in the cache dir")
	}
	ctx := context.Background()

	// The host a real fleet has: an ancient openssl, so a known release must report findings.
	pkgs := []inventory.Package{{Name: "libssl3", Version: "1.0.0-1", Arch: "amd64", SourceName: "openssl", SourceVersion: "1.0.0-1"}}

	type rel struct {
		family, version string
		known           bool // the DB has data
		eosl            *bool
	}
	yes, no := true, false
	rels := []rel{
		{"debian", "9", true, &yes}, {"debian", "10", true, &yes},
		{"debian", "11", true, nil}, // EOL in the DB of the day, not asserted
		{"debian", "12", true, &no}, {"debian", "13", true, &no},
		{"ubuntu", "18.04", true, &yes}, {"ubuntu", "23.10", true, &yes},
		{"ubuntu", "22.04", true, &no}, {"ubuntu", "24.04", true, &no},
		{"debian", "15", false, &no}, {"ubuntu", "27.10", false, &no},
	}
	for _, r := range rels {
		t.Run(r.family+"-"+r.version, func(t *testing.T) {
			os := inventory.OS{ID: r.family, Version: r.version}
			sbom, err := BuildSBOM(os, pkgs, nil)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := tr.Scan(ctx, sbom)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			// a fresh Trivy value: an empty canary cache, so the cost is measured
			fresh := &Trivy{Binary: tr.Binary, CacheDir: tr.CacheDir, Timeout: tr.Timeout}
			known, err := fresh.ReleaseKnown(ctx, r.family, r.version)
			took := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("findings=%d eosl=%v canary known=%v (%v)", len(rep.Findings), rep.EOSL, known, took.Round(time.Millisecond))
			if known != r.known {
				t.Errorf("ReleaseKnown = %v, want %v", known, r.known)
			}
			if r.eosl != nil && rep.EOSL != *r.eosl {
				t.Errorf("EOSL = %v, want %v", rep.EOSL, *r.eosl)
			}
			if r.known && len(rep.Findings) == 0 {
				t.Error("a release the DB knows reported nothing for an ancient openssl")
			}
			if !r.known && len(rep.Findings) != 0 {
				t.Error("unknown release reported findings")
			}
			if !r.known && rep.EOSL {
				t.Error("unknown release carries an EOSL flag: the canary would not be needed")
			}
			if took > 3*time.Second {
				t.Errorf("canary took %v", took)
			}

			// Through the real scanner loop.
			st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{{Name: "h", ZabbixID: "1", OS: os, Packages: pkgs}}); err != nil {
				t.Fatal(err)
			}
			sc := &Scanner{Engine: tr, Store: st, Interval: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
			sc.Once(ctx)
			hs, err := st.HostStatus(ctx)
			if err != nil || len(hs) != 1 || hs[0].ScanState != store.ScanOK {
				t.Fatalf("%+v %v", hs, err)
			}
			var want []string
			if r.eosl != nil && *r.eosl {
				want = append(want, store.LimitOSEOL)
			}
			if !r.known {
				want = append(want, store.LimitOSUnknown)
			}
			if r.eosl != nil && !slices.Equal(hs[0].ScanLimits, want) {
				t.Errorf("scan limits %v, want %v", hs[0].ScanLimits, want)
			}
			if len(want) > 0 && hs[0].CoverageState != store.StateUnknown {
				t.Errorf("coverage %s", hs[0].CoverageState)
			}
		})
	}
}
