package inventory

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// An Alpine host database (/lib/apk/db/installed): stanzas separated by empty lines.
const apkDB = "C:Q1abc=\nP:musl\nV:1.2.5-r9\nA:x86_64\nS:400000\nI:700000\nT:the musl c library\nU:https://musl.libc.org/\nL:MIT\no:musl\nm:Natanael Copa\nt:1730000000\nc:abcdef\np:so:libc.musl-x86_64.so.1=1\n\n" +
	"C:Q1def=\nP:libcrypto3\nV:3.3.2-r1\nA:x86_64\no:openssl\nL:Apache-2.0\n\n" +
	"P:busybox\nV:1.37.0-r12\nA:x86_64\n\n"

func TestScriptApk(t *testing.T) {
	h := newRPMHost(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "installed")
	writeFile(t, db, apkDB, 0o644)
	out, errs, rc := h.run("pw-apk.sh", "PW_APK_DB="+db)
	if rc != 0 || errs != "" {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	r, err := ParseApk(out)
	if err != nil || r.Rejected != 0 || len(r.Items) != 3 || r.Absent {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	// sorted by name; the origin is the package itself when the database has none
	if r.Items[0].Name != "busybox" || r.Items[0].SourceName != "busybox" || r.Items[1].Name != "libcrypto3" || r.Items[1].SourceName != "openssl" {
		t.Errorf("rows %+v", r.Items)
	}

	// no database: absent, exit 0 (a Debian host)
	out, _, rc = h.run("pw-apk.sh", "PW_APK_DB="+filepath.Join(dir, "none"))
	if r, err := ParseApk(out); rc != 0 || err != nil || !r.Absent {
		t.Errorf("no db: rc=%d %v %+v", rc, err, r)
	}
	// an empty database is a failure, never an empty clean list
	writeFile(t, db, "", 0o644)
	if out, _, rc = h.run("pw-apk.sh", "PW_APK_DB="+db); rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("empty db: rc=%d out=%q", rc, out)
	}
	// a package that does not fit the contract fails the whole item
	writeFile(t, db, "P:evil;name\nV:1.0-r0\nA:x86_64\n\n"+apkDB, 0o644)
	if out, _, rc = h.run("pw-apk.sh", "PW_APK_DB="+db); rc != 3 || strings.Contains(out, "#pw-v1") {
		t.Errorf("bad row: rc=%d out=%q", rc, out)
	}
}

const fakeApkList = "libcrypto3-3.3.2-r2 x86_64 {openssl} (Apache-2.0) [upgradable from: libcrypto3-3.3.2-r1]\n" +
	"musl-1.2.5-r10 x86_64 {musl} (MIT) [upgradable from: musl-1.2.5-r9]\n" +
	"gcc-doc-extra-13.2.1_git20240309-r1 x86_64 {gcc} (GPL-3.0) [upgradable from: gcc-doc-extra-13.2.1_git20240309-r0]\n" +
	"zlib-1.3.1-r2 x86_64 {zlib} (Zlib) [installed]\n" +
	"junk line\n"

func TestScriptApkUpgradable(t *testing.T) {
	h := newRPMHost(t)
	h.tool("apk", `[ "$1 $2" = "list -u" ] || exit 2; cat `+shellQuote(writeTemp(t, fakeApkList)))
	cache := t.TempDir()
	idx := filepath.Join(cache, "APKINDEX.abc.tar.gz")
	writeFile(t, idx, "x", 0o644)
	out, errs, rc := h.run("pw-apk-upgradable.sh", "PW_APK_CACHE="+cache)
	if rc != 0 || errs != "" {
		t.Fatalf("rc=%d err=%q", rc, errs)
	}
	r, err := ParseApkUpgradable(out)
	if err != nil || r.Rejected != 0 || len(r.Items) != 3 {
		t.Fatalf("%v %+v\n%s", err, r, out)
	}
	got := map[string]Upgradable{}
	for _, u := range r.Items {
		got[u.Name] = u
	}
	if g := got["gcc-doc-extra"]; g.Current != "13.2.1_git20240309-r0" || g.Candidate != "13.2.1_git20240309-r1" {
		t.Errorf("name with dashes: %+v", g)
	}
	if g := got["libcrypto3"]; g.Current != "3.3.2-r1" || g.Candidate != "3.3.2-r2" {
		t.Errorf("libcrypto3: %+v", g)
	}

	// an index older than the limit: the script fails, so the item is unknown, never "nothing to upgrade"
	old := time.Now().Add(-10 * 24 * time.Hour)
	if err := os.Chtimes(idx, old, old); err != nil {
		t.Fatal(err)
	}
	if out, _, rc = h.run("pw-apk-upgradable.sh", "PW_APK_CACHE="+cache); rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("old index: rc=%d out=%q", rc, out)
	}
	// ... unless the limit is raised
	if _, _, rc = h.run("pw-apk-upgradable.sh", "PW_APK_CACHE="+cache, "PW_APK_MAX_DAYS="+strconv.Itoa(30)); rc != 0 {
		t.Errorf("raised limit: rc=%d", rc)
	}
	// no apk: absent
	h2 := newRPMHost(t)
	out, _, rc = h2.run("pw-apk-upgradable.sh", "PW_APK_CACHE="+cache)
	if r, err := ParseApkUpgradable(out); rc != 0 || err != nil || !r.Absent {
		t.Errorf("no apk: rc=%d %v %+v", rc, err, r)
	}
	// apk fails: no value
	h3 := newRPMHost(t)
	h3.tool("apk", "exit 1")
	if out, _, rc = h3.run("pw-apk-upgradable.sh", "PW_APK_CACHE="+t.TempDir()); rc == 0 || strings.Contains(out, "#pw-v1") {
		t.Errorf("no index: rc=%d out=%q", rc, out)
	}
}

func writeTemp(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	writeFile(t, p, content, 0o644)
	return p
}
