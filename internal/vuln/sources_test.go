package vuln

import (
	"testing"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

func TestSetSources(t *testing.T) {
	pkgs := []inventory.Package{
		{Name: "linux-image-6.8.0-87-generic", Version: "6.8.0-87.88", Arch: "amd64", SourceName: "linux", SourceVersion: "6.8.0-87.88"},
		{Name: "linux-headers-6.8.0-87", Version: "6.8.0-87.88", Arch: "all", SourceName: "linux", SourceVersion: "6.8.0-87.88"},
		{Name: "bash", Version: "1:5.2-1", Arch: "amd64"}, // no source in the inventory: the package itself
		{Name: "libssl3", Version: "3.0.2", Arch: "amd64", SourceName: "openssl", SourceVersion: "3.0.2"},
	}
	fs := []store.Finding{
		{Ecosystem: store.EcoDeb, Pkg: "linux-image-6.8.0-87-generic", Installed: "6.8.0-87.88"},
		{Ecosystem: store.EcoDeb, Pkg: "linux-headers-6.8.0-87", Installed: "6.8.0-87.88"},
		{Ecosystem: store.EcoDeb, Pkg: "bash", Installed: "1:5.2-1"},
		{Ecosystem: store.EcoDeb, Pkg: "libssl3", Installed: "3.0.2"},
		{Ecosystem: store.EcoDeb, Pkg: "unknown-pkg", Installed: "1"},
		{Ecosystem: store.EcoPyPI, Pkg: "libssl3", Installed: "3.0.2"},
	}
	setSources(fs, pkgs)
	want := [][2]string{{"linux", "6.8.0-87.88"}, {"linux", "6.8.0-87.88"}, {"bash", "1:5.2-1"}, {"openssl", "3.0.2"}, {"", ""}, {"", ""}}
	for i, f := range fs {
		if got := [2]string{f.SourceName, f.SourceVersion}; got != want[i] {
			t.Errorf("%d %s: source %v, want %v", i, f.Pkg, got, want[i])
		}
	}
}
