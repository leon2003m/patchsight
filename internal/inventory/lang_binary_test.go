package inventory

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scanHostBinaries is scanHost with the binary scan switched on.
func scanHostBinaries(t *testing.T, root string) LangScan {
	t.Helper()
	t.Setenv("PW_LANG_BINARIES", "1")
	return scanHost(t, root)
}

// goBinary builds the bytes of a fake Go program: an ELF header, filler, then the build info block
// (inline format of Go 1.18 and later) with the given version and module text.
func goBinary(version, mod string) []byte {
	var b bytes.Buffer
	b.WriteString("\x7fELF")
	b.Write(make([]byte, 4096))
	for b.Len()%16 != 0 {
		b.WriteByte(0)
	}
	b.WriteString("\xff Go buildinf:")
	b.WriteByte(8)
	b.WriteByte(2)
	b.Write(make([]byte, 16))
	b.WriteByte(byte(len(version)))
	b.WriteString(version)
	if mod != "" {
		text := "0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6" + mod + "\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2"
		b.Write(binary.AppendUvarint(nil, uint64(len(text))))
		b.WriteString(text)
	} else {
		b.WriteByte(0)
	}
	b.Write(make([]byte, 128*1024)) // the scanner only takes executables of a plausible size
	return b.Bytes()
}

// rustBinary builds a minimal ELF64 file with a ".dep-v0" section holding data (nil: no such section).
func rustBinary(data []byte) []byte {
	names := "\x00.shstrtab\x00.dep-v0\x00"
	var body bytes.Buffer
	body.Write(make([]byte, 64)) // ELF header, filled in below
	body.WriteString("/rustc/0123456789abcdef0123456789abcdef01234567/library/core/src/lib.rs\x00")
	depOff := body.Len()
	body.Write(data)
	strOff := body.Len()
	body.WriteString(names)
	for body.Len()%8 != 0 {
		body.WriteByte(0)
	}
	shoff := body.Len()
	sh := func(name, typ uint32, off, size uint64) {
		var h [64]byte
		binary.LittleEndian.PutUint32(h[0:], name)
		binary.LittleEndian.PutUint32(h[4:], typ)
		binary.LittleEndian.PutUint64(h[24:], off)
		binary.LittleEndian.PutUint64(h[32:], size)
		body.Write(h[:])
	}
	sh(0, 0, 0, 0)
	sh(1, 3, uint64(strOff), uint64(len(names)))
	n := 2
	if data != nil {
		sh(11, 1, uint64(depOff), uint64(len(data)))
		n = 3
	}
	out := body.Bytes()
	copy(out, "\x7fELF\x02\x01\x01")
	binary.LittleEndian.PutUint64(out[40:], uint64(shoff))
	binary.LittleEndian.PutUint16(out[58:], 64)
	binary.LittleEndian.PutUint16(out[60:], uint16(n))
	binary.LittleEndian.PutUint16(out[62:], 1)
	out = append(out, make([]byte, 128*1024)...)
	return out
}

func zlibJSON(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestLangScriptBinariesOffByDefault(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "bin/tool"), string(goBinary("go1.22.3", "")), 0o755)
	if got := rows(scanHost(t, root)); len(got) != 0 {
		t.Fatalf("binaries must not be read unless PW_LANG_BINARIES=1: %v", got)
	}
}

func TestLangScriptGoBinary(t *testing.T) {
	root := t.TempDir()
	mod := "path\texample.com/app\nmod\texample.com/app\t(devel)\t\n" +
		"dep\tgithub.com/gin-gonic/gin\tv1.9.0\th1:abc=\n" +
		"dep\tgolang.org/x/net\tv0.7.0\th1:def=\n" +
		"dep\tgithub.com/old/mod\tv1.0.0\th1:ghi=\n=>\tgithub.com/new/mod\tv1.2.0\th1:jkl=\n" +
		"build\t-compiler=gc\n"
	writeFile(t, filepath.Join(root, "opt/app/server"), string(goBinary("go1.22.3 X:boringcrypto", mod)), 0o755)
	writeFile(t, filepath.Join(root, "opt/app/old"), string(goBinary("go1.21", "")), 0o755)
	writeFile(t, filepath.Join(root, "opt/app/notexec"), string(goBinary("go1.20.1", "")), 0o644)
	writeFile(t, filepath.Join(root, "opt/app/script.sh"), "#!/bin/sh\necho /rustc/\n"+strings.Repeat("x", 200000), 0o755)
	got := rows(scanHostBinaries(t, root))
	want := []string{
		"golang stdlib 1.22.3", "golang stdlib 1.21.0",
		"golang github.com/gin-gonic/gin v1.9.0", "golang golang.org/x/net v0.7.0",
		"golang github.com/new/mod v1.2.0",
	}
	for _, w := range want {
		if got[w] == "" {
			t.Errorf("missing %q in %v", w, got)
		}
	}
	for k := range got {
		if strings.Contains(k, "github.com/old/mod") || strings.Contains(k, "1.20.1") || strings.Contains(k, "unparsed") {
			t.Errorf("unexpected row %q", k)
		}
	}
}

func TestLangScriptGoBinaryUnreadable(t *testing.T) {
	root := t.TempDir()
	// pre-1.18 layout (flag bit 2 not set) and a replaced module without version
	old := goBinary("go1.16.5", "")
	i := bytes.Index(old, []byte("\xff Go buildinf:"))
	old[i+15] = 0
	writeFile(t, filepath.Join(root, "opt/a/old"), string(old), 0o755)
	writeFile(t, filepath.Join(root, "opt/b/local"), string(goBinary("go1.22.3", "dep\texample.com/x\tv1.0.0\th1:a=\n=>\t../x\t\t\n")), 0o755)
	l := scanHostBinaries(t, root)
	got := rows(l)
	if got["golang unparsed-lockfile unknown"] == "" {
		t.Fatalf("no marker: %v", got)
	}
	n := 0
	for _, p := range l.Packages {
		if p.IsUnparsed() {
			n = p.Count
		}
	}
	if n != 2 {
		t.Errorf("marker count = %d, want 2 (%v)", n, got)
	}
	if got["golang stdlib 1.22.3"] == "" {
		t.Errorf("stdlib of the readable header must still be listed: %v", got)
	}
}

func TestLangScriptRealGoBinary(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not installed")
	}
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "go.mod"), "module example.com/tiny\n\ngo 1.21\n", 0o644)
	writeFile(t, filepath.Join(src, "main.go"), "package main\n\nfunc main() { println(\"hi\") }\n", 0o644)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "opt"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gobin, "build", "-o", filepath.Join(root, "opt/tiny"), ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("go build failed: %v\n%s", err, b)
	}
	want, err := exec.Command(gobin, "env", "GOVERSION").Output()
	if err != nil {
		t.Skip("go env failed")
	}
	v := strings.TrimPrefix(strings.TrimSpace(string(want)), "go")
	if strings.Count(v, ".") == 1 {
		v += ".0"
	}
	got := rows(scanHostBinaries(t, root))
	if got["golang stdlib "+v] != "tiny" {
		t.Fatalf("stdlib %s of a real Go binary not found: %v", v, got)
	}
	for k := range got {
		if strings.Contains(k, "unparsed") {
			t.Errorf("real binary reported as not scanned: %v", got)
		}
	}
}

func TestLangScriptRustBinary(t *testing.T) {
	if _, err := exec.LookPath("gzip"); err != nil {
		t.Skip("gzip not installed")
	}
	root := t.TempDir()
	audit := `{"packages":[{"name":"myapp","version":"0.1.0","source":"local","dependencies":[1,2],"root":true},` +
		`{"name":"serde","version":"1.0.150","source":"crates.io","dependencies":[]},` +
		`{"name":"tokio","version":"1.20.0","source":"crates.io","kind":"build","dependencies":[]}]}`
	writeFile(t, filepath.Join(root, "opt/rs/good"), string(rustBinary(zlibJSON(t, audit))), 0o755)
	// a Rust program (toolchain path inside) without the audit section: not scanned
	writeFile(t, filepath.Join(root, "opt/rs2/plain"), string(rustBinary(nil)), 0o755)
	// a corrupt section
	writeFile(t, filepath.Join(root, "opt/rs3/broken"), string(rustBinary([]byte("not zlib data at all"))), 0o755)
	l := scanHostBinaries(t, root)
	got := rows(l)
	if got["cargo serde 1.0.150"] != "good" || got["cargo tokio 1.20.0"] != "good" {
		t.Errorf("dependencies of the audit section missing: %v", got)
	}
	if _, ok := got["cargo myapp 0.1.0"]; ok {
		t.Errorf("the local root crate must not be listed: %v", got)
	}
	for _, p := range l.Packages {
		if p.IsUnparsed() && p.Count != 2 {
			t.Errorf("marker count = %d, want 2", p.Count)
		}
	}
	if got["cargo unparsed-lockfile unknown"] == "" {
		t.Errorf("Rust programs without readable data must be markers: %v", got)
	}
}
