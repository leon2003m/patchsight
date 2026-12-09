package vuln

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func TestAPKSBOM(t *testing.T) {
	os_ := inventory.OS{ID: inventory.OSAlpine, Version: "3.12"}
	pkgs := []inventory.Package{
		{Name: "libcrypto1.1", Version: "1.1.1g-r0", Arch: "x86_64", SourceName: "openssl", SourceVersion: "1.1.1g-r0"},
		{Name: "musl", Version: "1.1.24-r9", Arch: "x86_64"},
	}
	b, err := BuildSBOM(os_, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	var d bom
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	if d.Components[0].Type != "operating-system" || d.Components[0].Name != "alpine" || d.Components[0].Version != "3.12" || len(d.Components) != 3 {
		t.Fatalf("%+v", d.Components)
	}
	c := d.Components[1]
	if c.PURL != "pkg:apk/alpine/libcrypto1.1@1.1.1g-r0?arch=x86_64&distro=3.12" || c.Properties[0].Value != "openssl" {
		t.Fatalf("%+v", c)
	}
	// no origin given: the package is its own source
	if p := d.Components[2].Properties; p[0].Value != "musl" || p[1].Value != "1.1.24-r9" {
		t.Fatalf("%+v", p)
	}
	// batches keep the OS component, as for the other formats
	bs, err := BuildSBOMs(os_, pkgs, nil)
	if err != nil || len(bs) != 1 || !strings.Contains(string(bs[0]), `"name":"alpine"`) {
		t.Fatalf("%v %d", err, len(bs))
	}
}

// TestAPKRealTrivy runs the real trivy on an Alpine SBOM. It is skipped unless PW_TRIVY_BIN and
// PW_TRIVY_CACHE (a cache dir with the vulnerability DB) are set.
func TestAPKRealTrivy(t *testing.T) {
	bin, cache := os.Getenv("PW_TRIVY_BIN"), os.Getenv("PW_TRIVY_CACHE")
	if bin == "" || cache == "" {
		t.Skip("PW_TRIVY_BIN and PW_TRIVY_CACHE not set")
	}
	tr := &Trivy{Binary: bin, CacheDir: cache, Timeout: 2 * time.Minute}
	sb, err := BuildSBOM(inventory.OS{ID: inventory.OSAlpine, Version: "3.12"}, []inventory.Package{
		{Name: "libcrypto1.1", Version: "1.1.1g-r0", Arch: "x86_64", SourceName: "openssl", SourceVersion: "1.1.1g-r0"},
		{Name: "musl", Version: "1.1.24-r9", Arch: "x86_64", SourceName: "musl", SourceVersion: "1.1.24-r9"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := tr.Scan(context.Background(), sb)
	if err != nil || len(rep.Findings) == 0 || rep.OSFamily != "alpine" {
		t.Fatalf("%v %d %q", err, len(rep.Findings), rep.OSFamily)
	}
	found := false
	for _, f := range rep.Findings {
		found = found || f.Pkg == "libcrypto1.1" // matched through its origin openssl
	}
	if !found {
		t.Error("no finding for libcrypto1.1 (origin openssl)")
	}
	for _, v := range []string{"3.12", "3.20"} {
		if known, err := tr.ReleaseKnown(context.Background(), inventory.OSAlpine, v); err != nil || !known {
			t.Errorf("canary for Alpine %s: %v %v", v, known, err)
		}
	}
}
