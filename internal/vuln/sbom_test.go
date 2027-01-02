package vuln

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"patchsight/internal/inventory"
)

func TestBuildSBOM(t *testing.T) {
	os := inventory.OS{ID: "ubuntu", Version: "24.04", Pretty: "Ubuntu 24.04.5 LTS"}
	pkgs := []inventory.Package{
		{Name: "bsdutils", Version: "1:2.39.3-9ubuntu6.6", Arch: "amd64", SourceName: "util-linux", SourceVersion: "2.39.3-9ubuntu6.6"},
		{Name: "libstdc++6", Version: "14.2.0-4+b1", Arch: "amd64", SourceName: "gcc-14", SourceVersion: "1:14.2.0-4"},
	}
	raw, err := BuildSBOM(os, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	var b bom
	if err := json.Unmarshal(raw, &b); err != nil || len(b.Components) != 3 {
		t.Fatalf("%v %s", err, raw)
	}
	if c := b.Components[0]; c.Type != "operating-system" || c.Name != "ubuntu" || c.Version != "24.04" {
		t.Errorf("os component: %+v", c)
	}
	c := b.Components[1]
	if want := "pkg:deb/ubuntu/bsdutils@2.39.3-9ubuntu6.6?arch=amd64&epoch=1&distro=ubuntu-24.04"; c.PURL != want {
		t.Errorf("purl %q", c.PURL)
	}
	if c.Version != "1:2.39.3-9ubuntu6.6" || len(c.Properties) != 2 ||
		c.Properties[0] != (property{"aquasecurity:trivy:SrcName", "util-linux"}) {
		t.Errorf("component: %+v", c)
	}
	c = b.Components[2]
	if !strings.Contains(c.PURL, "libstdc%2B%2B6@14.2.0-4%2Bb1?") || len(c.Properties) != 3 ||
		c.Properties[2] != (property{"aquasecurity:trivy:SrcEpoch", "1"}) || c.Properties[1].Value != "14.2.0-4" {
		t.Errorf("component: %+v", c)
	}
	if _, err := BuildSBOM(inventory.OS{Pretty: "Alpine"}, pkgs, nil); !errors.Is(err, ErrUnsupportedOS) {
		t.Errorf("err=%v", err)
	}
}

func TestInputHash(t *testing.T) {
	a := inventory.Package{Name: "a", Version: "1", Arch: "amd64", SourceName: "a", SourceVersion: "1"}
	b := inventory.Package{Name: "b", Version: "1", Arch: "amd64", SourceName: "b", SourceVersion: "1"}
	d12 := inventory.OS{ID: "debian", Version: "12"}
	h := InputHash(d12, []inventory.Package{a, b}, nil)
	if h != InputHash(d12, []inventory.Package{b, a}, nil) {
		t.Error("hash depends on order")
	}
	b.Version = "2"
	if h == InputHash(d12, []inventory.Package{a, b}, nil) || h == InputHash(inventory.OS{ID: "debian", Version: "13"}, []inventory.Package{a, a}, nil) {
		t.Error("hash ignores change")
	}
}

func TestInputHashLang(t *testing.T) {
	a := inventory.Package{Name: "a", Version: "1", Arch: "amd64", SourceName: "a", SourceVersion: "1"}
	d12 := inventory.OS{ID: "debian", Version: "12"}
	r := inventory.LangPackage{Ecosystem: "pypi", Name: "requests", Version: "2.25.1", Path: "/x", Count: 1}
	l := inventory.LangPackage{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Path: "/y", Count: 1}
	base := InputHash(d12, []inventory.Package{a}, nil)
	h := InputHash(d12, []inventory.Package{a}, []inventory.LangPackage{r, l})
	if h == base {
		t.Error("language packages do not change the hash")
	}
	if h != InputHash(d12, []inventory.Package{a}, []inventory.LangPackage{l, r}) {
		t.Error("hash depends on language package order")
	}
	r2 := r
	r2.Path, r2.Count = "/elsewhere", 3
	if h != InputHash(d12, []inventory.Package{a}, []inventory.LangPackage{r2, l}) {
		t.Error("path/count must not trigger a rescan")
	}
	r2.Version = "2.31.0"
	if h == InputHash(d12, []inventory.Package{a}, []inventory.LangPackage{r2, l}) {
		t.Error("language package version change does not change the hash")
	}
}

func TestBuildSBOMLang(t *testing.T) {
	lang := []inventory.LangPackage{
		{Ecosystem: "pypi", Name: "Typing_Extensions", Version: "4.0.0", Path: "/p", Count: 1},
		{Ecosystem: "pypi", Name: "requests", Version: "2.25.1", Path: "/p", Count: 1},
		{Ecosystem: "npm", Name: "@babel/traverse", Version: "7.20.0", Path: "/p", Count: 1},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Path: "/p", Count: 1},
	}
	raw, err := BuildSBOM(inventory.OS{ID: "debian", Version: "12"}, nil, lang)
	if err != nil {
		t.Fatal(err)
	}
	var b bom
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range b.Components[1:] {
		got = append(got, c.PURL)
	}
	want := []string{
		"pkg:pypi/typing-extensions@4.0.0",
		"pkg:pypi/requests@2.25.1",
		"pkg:npm/%40babel/traverse@7.20.0",
		"pkg:npm/lodash@4.17.20",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("purls = %v, want %v", got, want)
	}
	if b.Components[1].Name != "Typing_Extensions" {
		t.Errorf("component keeps the original name, got %q", b.Components[1].Name)
	}
}
