package vuln

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func rpmPkgs() []inventory.Package {
	return []inventory.Package{
		{Name: "openssl-libs", Version: "1:3.0.1-1.el9", Arch: "x86_64", SourceName: "openssl", SourceVersion: "1:3.0.1-1.el9"},
		{Name: "libstdc++", Version: "11.3.1-4.3.el9", Arch: "x86_64", SourceName: "gcc", SourceVersion: "11.3.1-4.3.el9"},
		{Name: "mytool", Version: "1.0~rc1-1^20240101", Arch: "noarch"}, // own source
	}
}

func TestBuildSBOMRPMPerDistro(t *testing.T) {
	cases := []struct {
		os                 inventory.OS
		osName, ns, distro string
	}{
		{inventory.OS{ID: "redhat", Version: "9"}, "redhat", "redhat", "rhel-9"},
		{inventory.OS{ID: "centos", Version: "9"}, "centos", "centos", "centos-9"},
		{inventory.OS{ID: "rocky", Version: "9"}, "rocky", "rocky", "rocky-9"},
		{inventory.OS{ID: "alma", Version: "9"}, "alma", "alma", "alma-9"},
		{inventory.OS{ID: "oracle", Version: "9"}, "oracle", "oracle", "ol-9"},
		{inventory.OS{ID: "fedora", Version: "39"}, "fedora", "fedora", "fedora-39"},
		{inventory.OS{ID: "sles", Version: "15.5"}, "suse linux enterprise server", "suse", "sles-15.5"},
		{inventory.OS{ID: "opensuse-leap", Version: "15.6"}, "opensuse-leap", "opensuse", "opensuse-leap-15.6"},
	}
	for _, c := range cases {
		t.Run(c.os.ID, func(t *testing.T) {
			raw, err := BuildSBOM(c.os, rpmPkgs(), nil)
			if err != nil {
				t.Fatal(err)
			}
			var b bom
			if err := json.Unmarshal(raw, &b); err != nil || len(b.Components) != 4 {
				t.Fatalf("%v %s", err, raw)
			}
			if o := b.Components[0]; o.Type != "operating-system" || o.Name != c.osName || o.Version != c.os.Version {
				t.Errorf("os component: %+v", o)
			}
			p := b.Components[1]
			want := "pkg:rpm/" + c.ns + "/openssl-libs@3.0.1-1.el9?arch=x86_64&epoch=1&distro=" + c.distro
			if p.PURL != want {
				t.Errorf("purl\n got %q\nwant %q", p.PURL, want)
			}
			if p.Version != "1:3.0.1-1.el9" {
				t.Errorf("version %q", p.Version)
			}
			wantProps := []property{{"aquasecurity:trivy:SrcName", "openssl"}, {"aquasecurity:trivy:SrcVersion", "3.0.1"},
				{"aquasecurity:trivy:SrcRelease", "1.el9"}, {"aquasecurity:trivy:SrcEpoch", "1"}}
			if !slices.Equal(p.Properties, wantProps) {
				t.Errorf("properties %+v", p.Properties)
			}
			// no epoch: no qualifier; "+" in the name is encoded; own source: no Src properties
			if q := b.Components[2]; !strings.HasPrefix(q.PURL, "pkg:rpm/"+c.ns+"/libstdc%2B%2B@11.3.1-4.3.el9?arch=x86_64&distro=") {
				t.Errorf("purl %q", q.PURL)
			}
			if m := b.Components[3]; len(m.Properties) != 0 || !strings.Contains(m.PURL, "@1.0~rc1-1%5E20240101?arch=noarch&distro=") {
				t.Errorf("own source: %+v", m)
			}
		})
	}
	// An id that is not an RPM distribution never gets a pkg:rpm purl.
	if _, err := buildRPMSBOM(inventory.OS{ID: "debian", Version: "12"}, nil, nil); !errors.Is(err, ErrUnsupportedOS) {
		t.Errorf("err=%v", err)
	}
	if _, err := BuildSBOM(inventory.OS{Pretty: "Arch Linux"}, rpmPkgs(), nil); !errors.Is(err, ErrUnsupportedOS) {
		t.Errorf("err=%v", err)
	}
	// Debian is unchanged.
	raw, _ := BuildSBOM(inventory.OS{ID: "debian", Version: "12"}, []inventory.Package{{Name: "bash", Version: "5.2-1", Arch: "amd64", SourceName: "bash", SourceVersion: "5.2-1"}}, nil)
	if !strings.Contains(string(raw), "pkg:deb/debian/bash@5.2-1") {
		t.Errorf("deb purl: %s", raw)
	}
}

func TestBuildSBOMsRPMKernelBatches(t *testing.T) {
	os := inventory.OS{ID: "rocky", Version: "9"}
	pkgs := []inventory.Package{
		{Name: "bash", Version: "5-1", Arch: "x86_64", SourceName: "bash", SourceVersion: "5-1"},
		{Name: "kernel-core", Version: "5.14.0-362.el9", Arch: "x86_64", SourceName: "kernel", SourceVersion: "5.14.0-362.el9"},
		{Name: "kernel-modules", Version: "5.14.0-362.el9", Arch: "x86_64", SourceName: "kernel", SourceVersion: "5.14.0-362.el9"},
		{Name: "kernel-default", Version: "5.14.21-1", Arch: "x86_64"}, // no source: its own name counts
	}
	sboms, err := BuildSBOMs(os, pkgs, nil)
	if err != nil || len(sboms) != 4 {
		t.Fatalf("%v: %d batches", err, len(sboms))
	}
	// A Debian package called kernel-* is not a heavy RPM kernel.
	d, _ := BuildSBOMs(inventory.OS{ID: "debian", Version: "12"}, []inventory.Package{
		{Name: "kernel-wedge", Version: "2.99", Arch: "all", SourceName: "kernel-wedge", SourceVersion: "2.99"},
		{Name: "bash", Version: "5-1", Arch: "amd64", SourceName: "bash", SourceVersion: "5-1"}}, nil)
	if len(d) != 1 {
		t.Errorf("debian batches: %d", len(d))
	}
}

// sbomEngine records the SBOMs the scanner hands to Trivy.
type sbomEngine struct {
	fakeEngine
	sboms [][]byte
}

func (e *sbomEngine) Scan(ctx context.Context, sbom []byte) (Report, error) {
	e.sboms = append(e.sboms, sbom)
	return e.fakeEngine.Scan(ctx, sbom)
}

// TestScannerRPMHost: an RPM host from the store is scanned with a pkg:rpm SBOM; a host of an OS that
// PatchSight does not match (Arch) is not scanned and is recorded as failed, never as clean.
func TestScannerRPMHost(t *testing.T) {
	sc, _, st, _ := newScanner(t)
	eng := &sbomEngine{fakeEngine: fakeEngine{db: DBStatus{Present: true, UpdatedAt: time.Now()}}}
	sc.Engine = eng
	ctx := context.Background()
	rocky := store.HostSnapshot{Name: "rk", ZabbixID: "1", OS: inventory.OS{ID: "rocky", Version: "9", Pretty: "Rocky Linux 9.3 (Blue Onyx)"}, Packages: rpmPkgs()}
	arch := store.HostSnapshot{Name: "arch", ZabbixID: "2", OS: inventory.OS{Pretty: "Arch Linux"}, Packages: rpmPkgs()}
	if err := st.ReplaceSnapshot(ctx, []store.HostSnapshot{rocky, arch}); err != nil {
		t.Fatal(err)
	}
	sc.Once(ctx)
	if len(eng.sboms) != 1 || !strings.Contains(string(eng.sboms[0]), "pkg:rpm/rocky/openssl-libs@3.0.1-1.el9?arch=x86_64\\u0026epoch=1\\u0026distro=rocky-9") {
		t.Fatalf("%d sboms: %s", len(eng.sboms), eng.sboms)
	}
	if s, ok, _ := st.GetScanState(ctx, "arch"); !ok || s.OK || s.Error == "" {
		t.Errorf("unsupported host: %+v", s)
	}
	if s, ok, _ := st.GetScanState(ctx, "rk"); !ok || !s.OK {
		t.Errorf("rpm host: %+v", s)
	}
}

func TestInputHashRPM(t *testing.T) {
	p := rpmPkgs()
	h := InputHash(inventory.OS{ID: "rocky", Version: "9"}, p, nil)
	if h == InputHash(inventory.OS{ID: "alma", Version: "9"}, p, nil) || h == InputHash(inventory.OS{ID: "rocky", Version: "8"}, p, nil) {
		t.Error("hash ignores the distribution")
	}
}

func TestRPMReleaseKey(t *testing.T) {
	for _, c := range []struct{ fam, in, want string }{
		{"rocky", "9.3", "9"}, {"rocky", "9", "9"}, {"redhat", "8.10", "8"}, {"fedora", "40", "40"},
		{"sles", "15.5", "15.5"}, {"sles", "15", "15"}, {"opensuse-leap", "15.6", "15.6"},
		{"rocky", "", ""}, {"rocky", "x", ""}, {"sles", "15.5.1", ""}, {"sles", "a", ""}, {"rocky", "9; rm", ""},
	} {
		if got := rpmReleaseKey(c.fam, c.in); got != c.want {
			t.Errorf("%s %q: %q want %q", c.fam, c.in, got, c.want)
		}
	}
}

// TestRPMFixtureReports reads reports of the real trivy (see below) through the
// whole report parser: SUSE advisory ids, epochs in the versions, the OS family.
func TestRPMFixtureReports(t *testing.T) {
	for _, c := range []struct {
		file, family, name, pkg, idPrefix, instPrefix string
	}{
		{"trivy-rocky9.json", "rocky", "9", "openssl-libs", "CVE-", "1:3.0.1-1.el9"},
		{"trivy-leap15.json", "opensuse-leap", "15.6", "openssl-1_1", "SUSE-SU-", "1.1.1d-11.3.1"},
	} {
		t.Run(c.file, func(t *testing.T) {
			fix, _ := filepath.Abs("testdata/rpm/" + c.file)
			tr := &Trivy{Binary: fakeTrivy(t, "cat "+fix), CacheDir: "/c", Timeout: 10 * time.Second}
			rep, err := tr.Scan(context.Background(), []byte(`{"bomFormat":"CycloneDX"}`))
			if err != nil {
				t.Fatal(err)
			}
			if rep.OSFamily != c.family || rep.OSName != c.name || rep.Rejected != 0 || len(rep.Findings) == 0 {
				t.Fatalf("family=%q name=%q rejected=%d findings=%d", rep.OSFamily, rep.OSName, rep.Rejected, len(rep.Findings))
			}
			found := false
			for _, f := range rep.Findings {
				if f.Ecosystem != store.EcoDeb {
					t.Errorf("OS package finding has ecosystem %q", f.Ecosystem)
				}
				if f.Pkg == c.pkg && strings.HasPrefix(f.VulnID, c.idPrefix) && f.Installed == c.instPrefix && f.FixedVersion != "" {
					found = true
				}
			}
			if !found {
				t.Errorf("no %s finding for %s %s", c.idPrefix, c.pkg, c.instPrefix)
			}
		})
	}
}

// TestRPMRealTrivy runs the real trivy on the SBOMs built from the fixture
// inventories of a Rocky Linux 9 and an openSUSE Leap 15 host. It needs a trivy
// binary and a DB: set PW_TRIVY_CACHE to a cache dir that holds db/trivy.db
// (`trivy image --download-db-only --cache-dir DIR` makes one) and, if trivy
// is not in PATH, PW_TRIVY_BIN. Without it the test is skipped. It also asks the
// release canary for every RPM family.
func TestRPMRealTrivy(t *testing.T) {
	cache := os.Getenv("PW_TRIVY_CACHE")
	if cache == "" {
		t.Skip("PW_TRIVY_CACHE not set (see the comment of this test)")
	}
	bin := os.Getenv("PW_TRIVY_BIN")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("trivy"); err != nil {
			t.Skip("no trivy binary")
		}
	}
	tr := &Trivy{Binary: bin, CacheDir: cache, Timeout: 2 * time.Minute}
	if !tr.DBStatus().Present {
		t.Fatal("no trivy DB in PW_TRIVY_CACHE")
	}
	for _, c := range []struct{ name, pkg, idPrefix string }{
		{"rocky9", "openssl-libs", "CVE-"},
		{"leap15", "openssl-1_1", "SUSE-SU-"},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw, err := os.ReadFile("testdata/rpm/" + c.name + ".rpm")
			if err != nil {
				t.Fatal(err)
			}
			osRaw, _ := os.ReadFile("testdata/rpm/" + c.name + ".os.json")
			pk, err := inventory.ParseRpm(string(raw))
			if err != nil || pk.Rejected != 0 {
				t.Fatalf("%v %+v", err, pk)
			}
			osInfo, err := inventory.ParseOS(string(osRaw))
			if err != nil || !osInfo.Supported() {
				t.Fatalf("%v %+v", err, osInfo)
			}
			sbom, err := BuildSBOM(osInfo, pk.Items, nil)
			if err != nil {
				t.Fatal(err)
			}
			if d := os.Getenv("PW_RPM_SBOM_DIR"); d != "" {
				_ = os.WriteFile(filepath.Join(d, c.name+".cdx.json"), sbom, 0o600)
			}
			rep, err := tr.Scan(context.Background(), sbom)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, f := range rep.Findings {
				if f.Pkg == c.pkg && strings.HasPrefix(f.VulnID, c.idPrefix) {
					n++
				}
			}
			t.Logf("%s: %d findings, %d on %s, family %s %s", c.name, len(rep.Findings), n, c.pkg, rep.OSFamily, rep.OSName)
			if n == 0 || rep.Rejected != 0 {
				t.Errorf("no finding for %s (rejected %d)", c.pkg, rep.Rejected)
			}
			if rep.OSFamily != osInfo.ID && !(osInfo.ID == "sles") {
				t.Errorf("trivy detected %q for %q", rep.OSFamily, osInfo.ID)
			}
		})
	}
	for _, c := range []struct {
		family, version string
		want            bool
	}{
		{"redhat", "9", true}, {"centos", "9", true}, {"rocky", "9.3", true}, {"alma", "9", true}, {"oracle", "9", true},
		{"sles", "15.5", true}, {"opensuse-leap", "15.6", true}, {"rocky", "99", false},
	} {
		known, err := tr.ReleaseKnown(context.Background(), c.family, c.version)
		if err != nil || known != c.want {
			t.Errorf("ReleaseKnown(%s %s) = %v, %v; want %v", c.family, c.version, known, err, c.want)
		}
	}
	if known, _ := tr.ReleaseKnown(context.Background(), "fedora", "39"); !known {
		t.Log("the Trivy DB has no Fedora advisories: Fedora hosts show as not covered")
	}
}
