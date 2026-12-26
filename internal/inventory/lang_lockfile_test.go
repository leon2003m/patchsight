package inventory

import (
	"archive/zip"
	"bytes"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseLangLockfileEcosystems(t *testing.T) {
	in := langHead +
		"cargo\tserde\t1.0.150\t/opt/app/Cargo.lock\t1\n" +
		"golang\tgithub.com/gin-gonic/gin\tv1.9.0\t/opt/app/go.mod\t1\n" +
		"golang\tgithub.com/foo/Bar\tv2.0.0+incompatible\t/opt/app/go.mod\t1\n" +
		"golang\tgolang.org/x/net\tv0.0.0-20230101000000-abcdef123456\t/opt/app/go.mod\t1\n" +
		"maven\torg.apache.logging.log4j:log4j-core\t2.14.1\t/opt/app/pom.xml\t1\n" +
		"maven\tcom.google.guava:guava\t31.0-jre\t/opt/app/gradle.lockfile\t2\n" +
		"cargo\tunparsed-lockfile\tunknown\t/opt/app/Cargo.lock\t1\n" +
		"golang\tunparsed-lockfile\tunknown\t/opt/old/go.mod\t3\n" +
		"maven\tunparsed-lockfile\tunknown\t/opt/app/lib.jar\t1\n"
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 9 || l.Rejected != 0 {
		t.Fatalf("got %d packages, %d rejected: %+v", len(l.Packages), l.Rejected, l.Packages)
	}
	unparsed := 0
	for _, p := range l.Packages {
		if p.IsUnparsed() {
			unparsed++
			if p.Matchable() || p.IsApp() {
				t.Errorf("marker must be neither matchable nor an app: %+v", p)
			}
		} else if !p.Matchable() {
			t.Errorf("package not matchable: %+v", p)
		}
	}
	if unparsed != 3 {
		t.Fatalf("unparsed markers: %d", unparsed)
	}
}

func TestParseLangLockfileRejects(t *testing.T) {
	in := langHead +
		"cargo\tbad name\t1.0.0\t/x\t1\n" +
		"cargo\tx/y\t1.0.0\t/x\t1\n" + // no slash in a crate name
		"maven\tnocolon\t1.0\t/x\t1\n" +
		"maven\ta:b:c\t1.0\t/x\t1\n" +
		"golang\tgithub.com/a/b\t\t/x\t1\n" +
		"golang\tgithub.com/a/b c\tv1.0.0\t/x\t1\n" +
		"golang\tunparsed-lockfile\tv1.0.0\t/x\t1\n" + // the marker is only valid with version "unknown"
		"pypi\tunparsed-lockfile\tunknown\t/x\t1\n" + // and only for the lockfile ecosystems
		"cargo\tunparsed-lockfile\tunknown\t/x\t1\n" +
		"cargo\tunparsed-lockfile\tunknown\t/y\t1\n" // duplicate
	l, err := ParseLang(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Packages) != 1 || l.Rejected != 9 {
		t.Fatalf("got %d packages, %d rejected: %+v", len(l.Packages), l.Rejected, l.Packages)
	}
}

// scanHost runs lab/agent/pw-lang-scan.sh against a fake tree and parses what it writes.
func scanHost(t *testing.T, root string) LangScan {
	t.Helper()
	for _, tool := range []string{"bash", "awk", "find", "xargs", "stat", "sort", "comm", "unzip", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	dpkg := filepath.Join(t.TempDir(), "dpkg")
	writeFile(t, filepath.Join(dpkg, "none.list"), "", 0o644)
	out := filepath.Join(t.TempDir(), "lang.txt")
	cmd := exec.Command("bash", "../../lab/agent/pw-lang-scan.sh", out)
	cmd.Env = append(os.Environ(), "PW_LANG_ROOTS="+root, "PW_LANG_DPKG_LISTS="+filepath.Join(dpkg, "*.list"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("scanner failed: %v\n%s", err, b)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLang(string(b))
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if l.Rejected != 0 {
		t.Fatalf("the parser rejected rows of the scanner:\n%s", b)
	}
	return l
}

func makeJar(t *testing.T, path string, files map[string]string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range files {
		w, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(c)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, buf.String(), 0o644)
}

// rows returns "eco name version" -> path (base name) of the scanner output.
func rows(l LangScan) map[string]string {
	m := map[string]string{}
	for _, p := range l.Packages {
		m[p.Ecosystem+" "+p.Name+" "+p.Version] = filepath.Base(p.Path)
	}
	return m
}

func TestLangScriptCargoGoGradle(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "rs/Cargo.lock"), `# generated
version = 3

[[package]]
name = "myapp"
version = "0.1.0"
dependencies = [
 "serde 1.0.150",
]

[[package]]
name = "serde"
version = "1.0.150"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "from-git"
version = "0.2.0"
source = "git+https://example.com/x/y#abc"
`, 0o644)
	writeFile(t, filepath.Join(root, "rs2/Cargo.lock"), "this is not a lock file\n", 0o644) // not Cargo
	writeFile(t, filepath.Join(root, "go/go.mod"), `module example.com/app

go 1.21

require github.com/gin-gonic/gin v1.9.0

require (
	golang.org/x/net v0.10.0 // indirect
	github.com/foo/Bar v2.0.0+incompatible
)
`, 0o644)
	writeFile(t, filepath.Join(root, "goold/go.mod"), "module example.com/old\n\ngo 1.16\n\nrequire github.com/a/b v1.0.0\n", 0o644)
	writeFile(t, filepath.Join(root, "gorep/go.mod"), "module example.com/rep\n\ngo 1.22\n\nrequire github.com/c/d v1.1.0\n\nreplace github.com/c/d => ../d\n", 0o644)
	writeFile(t, filepath.Join(root, "gr/gradle.lockfile"), `# Gradle generated file for dependency locking.
com.google.guava:guava:31.0-jre=compileClasspath,runtimeClasspath
org.slf4j:slf4j-api:1.7.30=runtimeClasspath
empty=annotationProcessor
`, 0o644)
	writeFile(t, filepath.Join(root, "gr2/gradle.lockfile"), "com.example:broken\n", 0o644)
	// dependency caches are not descended
	writeFile(t, filepath.Join(root, "x/vendor/Cargo.lock"), "[[package]]\nname = \"v\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n", 0o644)

	m := rows(scanHost(t, root))
	want := map[string]string{
		"cargo serde 1.0.150": "Cargo.lock", "cargo from-git 0.2.0": "Cargo.lock",
		"cargo unparsed-lockfile unknown":        "Cargo.lock",
		"golang github.com/gin-gonic/gin v1.9.0": "go.mod", "golang golang.org/x/net v0.10.0": "go.mod",
		"golang github.com/foo/Bar v2.0.0+incompatible": "go.mod",
		"golang github.com/a/b v1.0.0":                  "go.mod", "golang github.com/c/d v1.1.0": "go.mod",
		"golang unparsed-lockfile unknown":      "go.mod",
		"maven com.google.guava:guava 31.0-jre": "gradle.lockfile", "maven org.slf4j:slf4j-api 1.7.30": "gradle.lockfile",
		"maven unparsed-lockfile unknown": "gradle.lockfile",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("missing or wrong row %q (path %q)", k, m[k])
		}
	}
	if len(m) != len(want) {
		t.Errorf("unexpected rows: %v", m)
	}
}

func TestLangScriptMaven(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "mv/pom.xml"), `<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version>
  <!-- <dependency><groupId>no</groupId><artifactId>no</artifactId><version>9</version></dependency> -->
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>31.0-jre</version></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId></dependency>
  </dependencies>
</project>
`, 0o644)
	// version comes from a parent POM that is not in the file: not covered
	writeFile(t, filepath.Join(root, "mv2/pom.xml"), `<project><parent><groupId>o</groupId><artifactId>p</artifactId><version>1</version></parent>
<dependencies><dependency><groupId>x</groupId><artifactId>y</artifactId></dependency></dependencies></project>`, 0o644)
	// a version range is not a version
	writeFile(t, filepath.Join(root, "mv3/pom.xml"), `<project><dependencies><dependency><groupId>r</groupId><artifactId>s</artifactId><version>[1.0,2.0)</version></dependency></dependencies></project>`, 0o644)
	writeFile(t, filepath.Join(root, "mv4/pom.xml"), "<project><dependencies><dependency>\n", 0o644) // unbalanced
	pp := "#Generated by Maven\nversion=1.2.3\ngroupId=org.x\nartifactId=lib\n"
	makeJar(t, filepath.Join(root, "lib/lib.jar"), map[string]string{"META-INF/maven/org.x/lib/pom.properties": pp, "a/B.class": "x"})
	makeJar(t, filepath.Join(root, "lib/shaded.jar"), map[string]string{
		"META-INF/maven/org.y/one/pom.properties": "version=2.0\ngroupId=org.y\nartifactId=one\n",
		"META-INF/maven/org.y/two/pom.properties": "version=3.0\ngroupId=org.y\nartifactId=two\n"})
	makeJar(t, filepath.Join(root, "lib/plain.jar"), map[string]string{"a/B.class": "x"}) // no metadata
	makeJar(t, filepath.Join(root, "lib/fat.jar"), map[string]string{"BOOT-INF/lib/dep-1.0.jar": "x", "META-INF/maven/org.z/app/pom.properties": "version=1.0\ngroupId=org.z\nartifactId=app\n"})
	writeFile(t, filepath.Join(root, "lib/broken.jar"), "not a zip", 0o644)
	// an unpacked artifact
	writeFile(t, filepath.Join(root, "war/META-INF/maven/org.w/web/pom.properties"), "version=4.0\ngroupId=org.w\nartifactId=web\n", 0o644)

	m := rows(scanHost(t, root))
	for _, k := range []string{
		"maven org.apache.logging.log4j:log4j-core 2.14.1", "maven com.google.guava:guava 31.0-jre",
		"maven org.x:lib 1.2.3", "maven org.y:one 2.0", "maven org.y:two 3.0", "maven org.z:app 1.0", "maven org.w:web 4.0",
		"maven unparsed-lockfile unknown",
	} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing row %q in %v", k, m)
		}
	}
	if len(m) != 8 {
		t.Errorf("unexpected rows: %v", m)
	}
	// the unparsed marker counts every unreadable file: 3 poms (parent, range, unbalanced),
	// the jar without metadata, the fat jar with nested jars and the broken jar
	for _, p := range scanHost(t, root).Packages {
		if p.IsUnparsed() && p.Count != 6 {
			t.Errorf("unparsed count %d, want 6", p.Count)
		}
	}
}

func TestLangScriptNothingFound(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "empty/go.mod"), "", 0o644) // empty file: not a go.mod
	writeFile(t, filepath.Join(root, "ok/Cargo.lock"), "version = 3\n\n[[package]]\nname = \"only-root\"\nversion = \"0.1.0\"\n", 0o644)
	m := rows(scanHost(t, root))
	if len(m) != 1 || m["golang unparsed-lockfile unknown"] != "go.mod" {
		t.Fatalf("an empty go.mod must be reported as not scanned, a crate without dependencies is clean: %v", m)
	}
	if strings.Contains(strings.Join(keys(m), "\n"), "only-root") {
		t.Fatal("workspace crate reported")
	}
}

func keys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

// TestLangScriptResultMode: the result lists paths below 0700 homes, so it is 0640 (root and the agent
// group) when a group is known, and 0600 (root only) when none is found. Never world-readable.
func TestLangScriptResultMode(t *testing.T) {
	for _, tool := range []string{"bash", "awk", "find", "xargs", "sort", "comm", "timeout", "id", "chgrp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	cur, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	grp, err := user.LookupGroupId(cur.Gid)
	if err != nil {
		t.Skip(err)
	}
	for _, c := range []struct {
		env  []string
		mode os.FileMode
	}{
		{[]string{"PW_AGENT_GROUP=" + grp.Name}, 0o640},
		{[]string{"PW_AGENT_GROUP=", "PW_AGENT_USER=pw-no-such-user"}, 0o600},
	} {
		dpkg := filepath.Join(t.TempDir(), "dpkg")
		writeFile(t, filepath.Join(dpkg, "none.list"), "", 0o644)
		out := filepath.Join(t.TempDir(), "lang.txt")
		cmd := exec.Command("bash", "../../lab/agent/pw-lang-scan.sh", out)
		cmd.Env = append(os.Environ(), "PW_LANG_ROOTS="+t.TempDir(), "PW_LANG_DPKG_LISTS="+filepath.Join(dpkg, "*.list"))
		cmd.Env = append(cmd.Env, c.env...)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("scanner failed: %v\n%s", err, b)
		}
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != c.mode {
			t.Fatalf("%v: lang.txt mode %o, want %o", c.env, fi.Mode().Perm(), c.mode)
		}
	}
}

// shimFind puts a "find" in front of the real one that also reports a vanished entry (an ENOENT
// error and a candidate path that does not exist) and/or a FIFO as a candidate file, like a local
// user racing the root scan.
func shimFind(t *testing.T, root string, gone, fifo bool) string {
	t.Helper()
	real, err := exec.LookPath("find")
	if err != nil {
		t.Skip("find not installed")
	}
	bin := t.TempDir()
	script := "#!/bin/bash\n" + real + " \"$@\"\nrc=$?\ncase \"$*\" in *site-packages*) ;; *) exit $rc ;; esac\n"
	if fifo {
		script += "echo '" + root + "/site-packages/z-9.dist-info/METADATA'\n"
	}
	if gone {
		script += "echo '" + root + "/site-packages/gone-1.dist-info/METADATA'\n" +
			"echo \"find: '" + root + "/site-packages/gone-2': No such file or directory\" >&2\nexit 1\n"
	}
	script += "exit $rc\n"
	writeFile(t, filepath.Join(bin, "find"), script, 0o755)
	return bin
}

func runLangScan(t *testing.T, root, pathPrefix string, extra ...string) (string, []byte, error) {
	t.Helper()
	dpkg := filepath.Join(t.TempDir(), "dpkg")
	writeFile(t, filepath.Join(dpkg, "none.list"), "", 0o644)
	out := filepath.Join(t.TempDir(), "lang.txt")
	cmd := exec.Command("bash", "../../lab/agent/pw-lang-scan.sh", out)
	cmd.Env = append(os.Environ(), "PW_LANG_ROOTS="+root, "PW_LANG_DPKG_LISTS="+filepath.Join(dpkg, "*.list"), "PW_AGENT_GROUP=", "PW_AGENT_USER=pw-no-such-user")
	cmd.Env = append(cmd.Env, "PATH="+pathPrefix+":"+os.Getenv("PATH"))
	cmd.Env = append(cmd.Env, extra...)
	b, err := cmd.CombinedOutput()
	return out, b, err
}

// A file or directory that vanishes during the root scan is dropped, the run does not fail, and the
// result says "@truncated 1" (partial), never "complete".
func TestLangScriptVanishedEntryIsPartial(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "site-packages/x-1.dist-info/METADATA"), "Name: x\nVersion: 1\n", 0o644)
	out, logb, err := runLangScan(t, root, shimFind(t, root, true, false))
	if err != nil {
		t.Fatalf("a vanished entry must not fail the run: %v\n%s", err, logb)
	}
	if !strings.Contains(string(logb), "No such file or directory") {
		t.Errorf("the dropped entry is not logged:\n%s", logb)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLang(string(b))
	if err != nil {
		t.Fatal(err)
	}
	if !l.Truncated {
		t.Errorf("a result with a dropped entry must be marked partial:\n%s", b)
	}
	if m := rows(l); len(m) != 1 || m["pypi x 1"] != "METADATA" {
		t.Errorf("the other entries must stay: %v", m)
	}
}

// A FIFO in place of a candidate file must not hang the run: it fails (no result file is written, the
// old one ages out and the item becomes unsupported) and the reason is logged.
func TestLangScriptFifoFailsRun(t *testing.T) {
	if _, err := exec.LookPath("mkfifo"); err != nil {
		t.Skip("mkfifo not installed")
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "site-packages/x-1.dist-info/METADATA"), "Name: x\nVersion: 1\n", 0o644)
	if err := os.MkdirAll(filepath.Join(root, "site-packages/z-9.dist-info"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("mkfifo", filepath.Join(root, "site-packages/z-9.dist-info/METADATA")).Run(); err != nil {
		t.Skip(err)
	}
	started := time.Now()
	out, logb, err := runLangScan(t, root, shimFind(t, root, false, true), "PW_LANG_AWK_TIMEOUT=2")
	if err == nil {
		t.Fatalf("a blocking file must fail the run:\n%s", logb)
	}
	if time.Since(started) > 30*time.Second {
		t.Errorf("the run was not bounded: %s", time.Since(started))
	}
	if !strings.Contains(string(logb), "timed out") {
		t.Errorf("the failure is not logged:\n%s", logb)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a failed run must not write a result")
	}
}

// Many paths of one small pom.properties (hardlinks) are capped by count and by bytes; a cap that is
// hit marks the result partial ("@truncated 1"), and below the caps the result is complete.
func TestLangScriptPomPropertiesCaps(t *testing.T) {
	root := t.TempDir()
	first := filepath.Join(root, "d0/META-INF/maven/g/x/pom.properties")
	writeFile(t, first, "groupId=g\nartifactId=x\nversion=1.0\n", 0o644)
	for i := 1; i < 40; i++ {
		p := filepath.Join(root, "d"+strconv.Itoa(i), "META-INF/maven/g/x/pom.properties")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(first, p); err != nil {
			t.Skip(err)
		}
	}
	for _, c := range []struct {
		env   string
		trunc bool
	}{
		{"PW_LANG_MAXPOMPROPS=1000", false},
		{"PW_LANG_MAXPOMPROPS=10", true},
		{"PW_LANG_MAXPROPBYTES=100", true},
	} {
		out, logb, err := runLangScan(t, root, "/usr/bin", c.env)
		if err != nil {
			t.Fatalf("%s: %v\n%s", c.env, err, logb)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		l, err := ParseLang(string(b))
		if err != nil {
			t.Fatal(err)
		}
		if l.Truncated != c.trunc {
			t.Errorf("%s: truncated=%v, want %v\n%s", c.env, l.Truncated, c.trunc, b)
		}
		if m := rows(l); m["maven g:x 1.0"] != "pom.properties" {
			t.Errorf("%s: the artifact is missing: %v", c.env, m)
		}
	}
}

// A directory the scanner cannot open does not fail the run: it is listed as an "@unreadable" line,
// so the host shows it as not scanned. Needs a user that is not root.
func TestLangScriptUnreadableDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every directory")
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "ok/Cargo.lock"), "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.150\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n", 0o644)
	secret := filepath.Join(root, "secret")
	if err := os.Mkdir(secret, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secret, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(secret, 0o700) })
	l := scanHost(t, root)
	if len(l.Unreadable) != 1 || l.Unreadable[0] != secret {
		t.Fatalf("unreadable: %v", l.Unreadable)
	}
	if rows(l)["cargo serde 1.0.150"] == "" {
		t.Fatalf("readable part missing: %v", rows(l))
	}
}

// TestLangScanOwnedFilesWithoutDpkg: on a host without dpkg (Red Hat family, SUSE, Arch, Alpine) the scan takes the
// file list of the other package manager and skips its files; with no package manager it fails, never an empty list.
func TestLangScanOwnedFilesWithoutDpkg(t *testing.T) {
	root := t.TempDir()
	owned := filepath.Join(root, "lib", "python3", "site-packages", "requests-2.31.0.dist-info")
	free := filepath.Join(root, "venv", "lib", "python3", "site-packages", "flask-3.0.0.dist-info")
	writeFile(t, filepath.Join(owned, "METADATA"), "Name: requests\nVersion: 2.31.0\n", 0o644)
	writeFile(t, filepath.Join(free, "METADATA"), "Name: flask\nVersion: 3.0.0\n", 0o644)
	run := func(ownedCmd string) (string, error) {
		out := filepath.Join(t.TempDir(), "lang.txt")
		cmd := exec.Command("bash", "../../lab/agent/pw-lang-scan.sh", out)
		cmd.Env = append(os.Environ(), "PW_LANG_ROOTS="+root, "PW_LANG_DPKG_LISTS="+filepath.Join(t.TempDir(), "*.list"), "PW_LANG_OWNED_CMD="+ownedCmd)
		if b, err := cmd.CombinedOutput(); err != nil {
			return string(b), err
		}
		b, err := os.ReadFile(out)
		return string(b), err
	}
	got, err := run("printf '%s\\n' " + filepath.Join(owned, "METADATA"))
	if err != nil {
		t.Fatalf("scanner failed: %v\n%s", err, got)
	}
	if !strings.Contains(got, "pypi\tflask\t3.0.0") || strings.Contains(got, "requests") {
		t.Fatalf("want flask only (requests is owned by the package manager):\n%s", got)
	}
	if got, err := run("exit 1"); err == nil {
		t.Fatalf("no package file list must fail the scan, got:\n%s", got)
	}
}
