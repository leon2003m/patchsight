package inventory

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mainRows returns "module version" -> path of the software modules (main modules of Go programs) of a scan.
func mainRows(l LangScan) map[string]string {
	m := map[string]string{}
	for _, p := range l.Packages {
		if p.Main {
			m[p.Name+" "+p.Version] = p.Path
		}
	}
	return m
}

func TestLangScriptGoMainModule(t *testing.T) {
	root := t.TempDir()
	hex := "0123456789abcdef0123456789abcdef01234567"
	progs := map[string]string{
		// a release version in the mod line is used as it is
		"opt/rel/prog": "path\texample.com/rel/cmd\nmod\texample.com/rel\tv1.4.2\th1:abc=\ndep\texample.com/dep\tv0.1.0\th1:d=\n",
		// "(devel)": the linker flag whose variable is named version, quotes and the Go quoting of ldflags included
		"opt/ldx/prog": "mod\texample.com/ldx\t(devel)\t\nbuild\t-ldflags=\"-s -w -X 'example.com/ldx/internal/version.channel=stable' -X 'example.com/ldx/internal/version.version=v0.107.52'\"\n",
		// the exact name "version" wins over another name that only ends in "Version"
		"opt/ldy/prog": "mod\texample.com/ldy\t\t\nbuild\t-ldflags=-X main.buildVersion=9.9.9 -X main.version=1.2.3\n",
		// a value that is no version is not used: the revision becomes a pseudo version
		"opt/vcs/prog": "mod\texample.com/vcs\t(devel)\t\nbuild\t-ldflags=\"-X main.version=dev\"\nbuild\tvcs=git\nbuild\tvcs.revision=" + hex + "\nbuild\tvcs.time=2024-05-06T07:08:09Z\n",
		// a revision without a time
		"opt/rev/prog": "mod\texample.com/rev\t(devel)\t\nbuild\tvcs.revision=" + hex + "\n",
		// nothing usable
		"opt/non/prog": "mod\texample.com/non\t(devel)\t\nbuild\t-compiler=gc\n",
		// no identity: a program built from files, and a module path that no site serves
		"opt/cla/prog": "path\tcommand-line-arguments\nmod\tcommand-line-arguments\t(devel)\t\n",
		"opt/loc/prog": "mod\tmyapp\t(devel)\t\nbuild\t-ldflags=-X main.version=1.0.0\n",
	}
	for p, mod := range progs {
		writeFile(t, filepath.Join(root, p), string(goBinary("go1.22.3", mod)), 0o755)
	}
	l := scanHostBinaries(t, root)
	got := mainRows(l)
	want := map[string]string{
		"example.com/rel v1.4.2":                             "opt/rel/prog",
		"example.com/ldx v0.107.52":                          "opt/ldx/prog",
		"example.com/ldy v1.2.3":                             "opt/ldy/prog",
		"example.com/vcs v0.0.0-20240506070809-0123456789ab": "opt/vcs/prog",
		"example.com/rev v0.0.0-00010101000000-0123456789ab": "opt/rev/prog",
		"example.com/non unknown":                            "opt/non/prog",
	}
	for k, p := range want {
		if !strings.HasSuffix(got[k], "/"+p) {
			t.Errorf("module %q: path %q, want suffix %q (all: %v)", k, got[k], p, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d modules, want %d: %v", len(got), len(want), got)
	}
	for _, p := range l.Packages {
		if p.Main && (p.Ecosystem != EcoGolang || p.Count != 1 || !p.IsModule()) {
			t.Errorf("module row is wrong: %+v", p)
		}
		if p.Name == "example.com/dep" && p.Main {
			t.Errorf("a dependency is no module: %+v", p)
		}
	}
	if l.Rejected != 0 {
		t.Errorf("rejected rows: %d", l.Rejected)
	}
	// the dependency row of the same binary stays a plain library
	if rows(l)["golang example.com/dep v0.1.0"] == "" {
		t.Errorf("dependency row missing: %v", rows(l))
	}
}

// A Go program built by the real toolchain: the main module comes from the real build info.
func TestLangScriptRealGoBinaryMainModule(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "go.mod"), "module example.com/tiny/app\n\ngo 1.21\n", 0o644)
	writeFile(t, filepath.Join(src, "main.go"), "package main\n\nvar version = \"dev\"\n\nfunc main() { println(version) }\n", 0o644)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "opt/tiny/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gobin, "build", "-ldflags", "-X main.version=7.8.9", "-o", filepath.Join(root, "opt/tiny/bin/tinyd"), ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "CGO_ENABLED=0", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("go build failed: %v\n%s", err, b)
	}
	l := scanHostBinaries(t, root)
	got := mainRows(l)
	if p := got["example.com/tiny/app v7.8.9"]; !strings.HasSuffix(p, "/opt/tiny/bin/tinyd") || len(got) != 1 {
		t.Fatalf("main module of a real binary two directories below /opt: %v", got)
	}
}

func TestParseLangGoMain(t *testing.T) {
	in := "#pw-v1 lang\n@generated\t2026-12-19T03:00:00Z\n@truncated\t0\n" +
		"gomain\tgithub.com/AdguardTeam/AdGuardHome\tv0.107.52\t/opt/AdGuardHome/AdGuardHome\t1\n" +
		"golang\tgithub.com/AdguardTeam/AdGuardHome\tv0.107.52\t/opt/other/tool\t1\n" +
		"gomain\texample.com/rev\tv0.0.0-20240506070809-0123456789ab\t/opt/rev\t1\n" +
		"gomain\texample.com/none\tunknown\t/opt/none\t1\n" +
		"gomain\tbad name\tv1.0.0\t/opt/x\t1\n" +
		"gomain\tgithub.com/AdguardTeam/AdGuardHome\tv0.107.52\t/opt/AdGuardHome/AdGuardHome\t1\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 4 || l.Rejected != 2 {
		t.Fatalf("packages %d, rejected %d: %+v", len(l.Packages), l.Rejected, l.Packages)
	}
	main, lib, rev, none := l.Packages[0], l.Packages[1], l.Packages[2], l.Packages[3]
	if !main.Main || main.Ecosystem != EcoGolang || !main.IsModule() || lib.Main || lib.IsModule() {
		t.Errorf("roles: main %+v lib %+v", main, lib)
	}
	if main.PURL() != "pkg:golang/github.com/AdguardTeam/AdGuardHome@v0.107.52" {
		t.Errorf("purl %q", main.PURL())
	}
	if !IsPseudoVersion(rev.Version) || rev.ReleaseVersion() || rev.PURL() != "" {
		t.Errorf("a revision is no release: %+v", rev)
	}
	if none.Matchable() || none.PURL() != "" || !none.IsModule() {
		t.Errorf("unknown version: %+v", none)
	}
}

func TestIsPseudoVersion(t *testing.T) {
	for v, want := range map[string]bool{
		"v0.0.0-20240506070809-0123456789ab":         true,
		"v1.2.4-0.20240506070809-0123456789ab":       true,
		"v1.2.4-pre.0.20240506070809-0123456789ab":   true,
		"v1.2.4-0.20240506070809-0123456789ab+dirty": true,
		"v1.2.3":                 false,
		"v1.2.3-rc1":             false,
		"v0.107.52+incompatible": false,
		"v1.0.0-20240506070809":  false,
	} {
		if got := IsPseudoVersion(v); got != want {
			t.Errorf("IsPseudoVersion(%q) = %v", v, got)
		}
	}
}
