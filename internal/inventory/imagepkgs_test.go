package inventory

import (
	"errors"
	"strings"
	"testing"
)

const (
	imgA = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	imgB = "sha256:0000000000000000000000000000000000000000000000000000000000000002"
)

func imgItem(parts ...string) string {
	return "#pw-v1 docker-image-pkgs\n" + strings.Join(parts, "\n") + "\n@end\n"
}

func hex8(i int) string {
	const h = "0123456789abcdef"
	var o [8]byte
	for k := 7; k >= 0; k-- {
		o[k] = h[i&15]
		i >>= 4
	}
	return string(o[:])
}

func TestParseDockerImagePkgsDeb(t *testing.T) {
	r, err := ParseDockerImagePkgs(imgItem(
		"@image\t"+imgA+"\tok\tdeb\tDebian GNU/Linux 12 (bookworm)",
		"libc6\t2.36-9\tamd64\tglibc\t2.36-9",
		"bad pkg\t1\tamd64\tx\t1",
		"@skipped\t3"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Skipped != 3 || len(r.Images) != 1 {
		t.Fatalf("%+v", r)
	}
	l := r.Images[0]
	if l.OS.ID != "debian" || l.OS.Version != "12" || len(l.Packages) != 1 || l.Rejected != 1 || l.SkipReason() != "" {
		t.Fatalf("%+v reason=%q", l, l.SkipReason())
	}
	if l.Packages[0].SourceName != "glibc" {
		t.Fatal(l.Packages)
	}
}

func TestParseDockerImagePkgsRpmAndPacman(t *testing.T) {
	r, err := ParseDockerImagePkgs(imgItem(
		"@image\t"+imgA+"\tok\trpm\tRocky Linux 9.3 (Blue Onyx)",
		"openssl-libs\t1\t3.0.7\t24.el9\tx86_64\topenssl-3.0.7-24.el9.src.rpm",
		"@image\t"+imgB+"\tok\tpacman\tArch Linux",
		"glibc\t2.39-1\tx86_64"))
	if err != nil {
		t.Fatal(err)
	}
	a, b := r.Find(imgA), r.Find(imgB)
	if a == nil || b == nil || a.OS.ID != OSRocky || a.Packages[0].Version != "1:3.0.7-24.el9" || a.SkipReason() != "" {
		t.Fatalf("%+v", a)
	}
	if b.OS.ID != OSArch || len(b.Packages) != 1 || b.SkipReason() != "" {
		t.Fatalf("%+v", b)
	}
}

func TestLocalImageNotScannable(t *testing.T) {
	cases := map[string]string{
		"@image\t" + imgA + "\tcut\tdeb\tDebian GNU/Linux 12 (bookworm)":     "cut off",
		"@image\t" + imgA + "\trpm-no-tool\trpm\tRocky Linux 9.3":            "no rpm tool",
		"@image\t" + imgA + "\tunsupported-db\t-\tAlpine Linux v3.20":        "not supported",
		"@image\t" + imgA + "\tno-os-release\t-\t":                           "os-release",
		"@image\t" + imgA + "\tsurprise\t-\t":                                "does not know",
		"@image\t" + imgA + "\tok\tdeb\tAlpine Linux v3.20":                  "does not fit",
		"@image\t" + imgA + "\tok\tapk\tAlpine Linux edge":                   "not supported for package matching",
		"@image\t" + imgA + "\tok\tapk\tAlpine Linux v3.20":                  "nothing was checked",
		"@image\t" + imgA + "\tok\trpm\tDebian GNU/Linux 12 (bookworm)":      "does not fit",
		"@image\t" + imgA + "\tok\tdeb\tDebian GNU/Linux 12 (bookworm)":      "nothing was checked",
		"@image\t" + imgA + "\tok\tdeb\t<script>alert(1)</script> Debian 12": "os-release",
	}
	for line, want := range cases {
		r, err := ParseDockerImagePkgs(imgItem(line))
		if err != nil || len(r.Images) != 1 {
			t.Fatalf("%q: %v %+v", line, err, r)
		}
		if got := r.Images[0].SkipReason(); !strings.Contains(got, want) {
			t.Errorf("%q: reason %q, want %q", line, got, want)
		}
	}
}

func TestParseDockerImagePkgsRejectsBrokenInput(t *testing.T) {
	ok := "@image\t" + imgA + "\tok\tdeb\tDebian GNU/Linux 12 (bookworm)\nlibc6\t1\tamd64\tglibc\t1"
	for name, in := range map[string]string{
		"no header":      "@image\t" + imgA + "\tok\tdeb\tx\n@end\n",
		"no end":         "#pw-v1 docker-image-pkgs\n" + ok + "\n",
		"row first":      imgItem("libc6\t1\tamd64\tglibc\t1"),
		"bad image id":   imgItem("@image\tsha256:xyz\tok\tdeb\tDebian GNU/Linux 12"),
		"bad format":     imgItem("@image\t" + imgA + "\tok\tzip\tDebian GNU/Linux 12"),
		"bad status":     imgItem("@image\t" + imgA + "\tOK!\tdeb\tDebian GNU/Linux 12"),
		"short block":    imgItem("@image\t" + imgA + "\tok"),
		"bad skipped":    imgItem("@skipped\tmany"),
		"negative count": imgItem("@skipped\t-1"),
	} {
		if _, err := ParseDockerImagePkgs(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ParseDockerImagePkgs(imgItem(ok)); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 0; i <= MaxLocalImages; i++ {
		b.WriteString("@image\tsha256:" + strings.Repeat("0", 56) + hex8(i) + "\tcut\tdeb\t\n")
	}
	if _, err := ParseDockerImagePkgs("#pw-v1 docker-image-pkgs\n" + b.String() + "@end\n"); !errors.Is(err, ErrTooManyRows) {
		t.Errorf("too many images: %v", err)
	}
}

func TestParseDockerImagePkgsCutRows(t *testing.T) {
	var b strings.Builder
	b.WriteString("@image\t" + imgA + "\tok\tdeb\tDebian GNU/Linux 12 (bookworm)\n")
	for i := 0; i <= MaxLocalImagePkgs; i++ {
		b.WriteString("pkg\t1\tamd64\ts\t1\n")
	}
	r, err := ParseDockerImagePkgs(wrap(t, "#pw-v1 docker-image-pkgs\n"+b.String()+"@end\n"))
	if err != nil || r.Images[0].Status != ImgCut || len(r.Images[0].Packages) != 0 {
		t.Fatalf("%v %+v", err, r.Images)
	}
}

func TestLocalImageDigest(t *testing.T) {
	mk := func(rows ...string) LocalImage {
		r, err := ParseDockerImagePkgs(imgItem(append([]string{"@image\t" + imgA + "\tok\tdeb\tDebian GNU/Linux 12 (bookworm)"}, rows...)...))
		if err != nil {
			t.Fatal(err)
		}
		return r.Images[0]
	}
	a := mk("a\t1\tamd64\ta\t1", "b\t1\tamd64\tb\t1")
	b := mk("b\t1\tamd64\tb\t1", "a\t1\tamd64\ta\t1")
	c := mk("a\t1\tamd64\ta\t1")
	if a.Digest() != b.Digest() || a.Digest() == c.Digest() || !reDigest.MatchString(a.Digest()) {
		t.Fatalf("%s %s %s", a.Digest(), b.Digest(), c.Digest())
	}
	back := PackagesFromRows(strings.Join(a.PackageRows(), "\n"))
	if len(back) != 2 || back[0] != a.Packages[0] {
		t.Fatalf("%v", back)
	}
}

func TestParseDockerImageID(t *testing.T) {
	line := "web\timg:1\t\t\trunning\t\t\t" + imgA
	r, err := ParseDocker("#pw-v1 docker\n" + line + "\nold\timg:1\t\t\trunning\n")
	if err != nil || len(r.Items) != 2 || r.Items[0].ImageID != imgA || r.Items[1].ImageID != "" || r.Rejected != 0 {
		t.Fatalf("%v %+v", err, r)
	}
	r, _ = ParseDocker("#pw-v1 docker\nweb\timg:1\t\t\trunning\t\t\tnot-an-id\n")
	if r.Rejected != 1 {
		t.Fatalf("bad image id accepted: %+v", r)
	}
}

func TestParseDockerImagePkgsApk(t *testing.T) {
	r, err := ParseDockerImagePkgs(imgItem(
		"@image\t"+imgA+"\tok\tapk\tAlpine Linux v3.20",
		"libcrypto3\t3.3.2-r0\tx86_64\topenssl",
		"busybox\t1.36.1-r0\tx86_64\tbusybox",
		"bad name!\t1\tx86_64\tx"))
	if err != nil {
		t.Fatal(err)
	}
	l := r.Images[0]
	if l.OS.ID != OSAlpine || l.OS.Version != "3.20" || len(l.Packages) != 2 || l.Rejected != 1 || l.SkipReason() != "" {
		t.Fatalf("%+v %q", l, l.SkipReason())
	}
	if p := l.Packages[1]; p.Name != "libcrypto3" || p.SourceName != "openssl" || p.SourceVersion != "3.3.2-r0" {
		t.Fatalf("%+v", p)
	}
	// a host with the apk items has Alpine as its OS too (patchsight.apk)
	if OSFromPretty("Alpine Linux v3.20").ID != OSAlpine {
		t.Error("the host OS mapping must know Alpine")
	}
	if ImageOSFromPretty("Debian GNU/Linux 12 (bookworm)").ID != "debian" || ImageOSFromPretty("Alpine Linux edge").ID != "" {
		t.Error("image OS mapping")
	}
}
