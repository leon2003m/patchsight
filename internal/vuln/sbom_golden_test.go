package vuln

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Golden input of the Trivy scan for an Ubuntu and a Debian host: what Trivy 0.75/0.76 needs to match the
// distro advisories with their fixed versions (checked against a real DB: libc6 2.39-0ubuntu8.1 -> fixed
// 2.39-0ubuntu8.2 and so on).
func TestBuildSBOMGoldenDistro(t *testing.T) {
	cases := []struct {
		os   inventory.OS
		want []string
	}{
		{inventory.OS{ID: "ubuntu", Version: "24.04"}, []string{
			`"type":"operating-system","name":"ubuntu","version":"24.04"`,
			`"purl":"pkg:deb/ubuntu/libc6@2.39-0ubuntu8.12?arch=amd64&distro=ubuntu-24.04"`,
			`{"name":"aquasecurity:trivy:SrcName","value":"glibc"},{"name":"aquasecurity:trivy:SrcVersion","value":"2.39-0ubuntu8.12"}`,
			`"purl":"pkg:deb/ubuntu/dbus@1.14.10-4ubuntu4.1?arch=amd64&distro=ubuntu-24.04"`,
		}},
		{inventory.OS{ID: "debian", Version: "12"}, []string{
			`"type":"operating-system","name":"debian","version":"12"`,
			`"purl":"pkg:deb/debian/libc6@2.39-0ubuntu8.12?arch=amd64&distro=debian-12"`,
		}},
	}
	pkgs := []inventory.Package{
		{Name: "libc6", Version: "2.39-0ubuntu8.12", Arch: "amd64", SourceName: "glibc", SourceVersion: "2.39-0ubuntu8.12"},
		{Name: "dbus", Version: "1.14.10-4ubuntu4.1", Arch: "amd64", SourceName: "dbus", SourceVersion: "1.14.10-4ubuntu4.1"},
	}
	for _, c := range cases {
		b, err := BuildSBOM(c.os, pkgs, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(strings.ReplaceAll(string(b), `\u0026`, "&"), strings.ReplaceAll(w, `\u0026`, "&")) {
				t.Errorf("%s: SBOM lacks %s\n%s", c.os.ID, w, b)
			}
		}
	}
}

func TestScannerDebugDirKeepsInput(t *testing.T) {
	dir := t.TempDir()
	s := &Scanner{DebugDir: filepath.Join(dir, "dbg"), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	tg := store.ScanTarget{Name: "h/1", OS: inventory.OS{ID: "ubuntu", Version: "24.04"}}
	s.keepDebug(tg, [][]byte{[]byte("{}")}, nil)
	s.keepDebug(tg, nil, []store.Finding{{Ecosystem: "deb", Status: "affected"}, {Ecosystem: "deb", Status: "fixed", FixedVersion: "1"}})
	for _, f := range []string{"h_1.0.cdx.json", "h_1.summary.json"} {
		if _, err := os.Stat(filepath.Join(dir, "dbg", f)); err != nil {
			t.Error(err)
		}
	}
	(&Scanner{}).keepDebug(tg, [][]byte{[]byte("{}")}, nil) // off: no panic, no files
}
