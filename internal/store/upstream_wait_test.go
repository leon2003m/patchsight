package store

import (
	"strings"
	"testing"
	"time"

	"patchsight/internal/inventory"
)

func TestUpstreamWait(t *testing.T) {
	e := newImgEnv(t, true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, UpdateCheck: true})
	// advisory.AtNewestRelease for these fixtures (the store cannot import advisory)
	atNewest := func(m MainSoftware) bool { return m.Compare == strings.TrimPrefix(m.Release.Latest, "v") }
	dig := imgDig(0)
	ctr := inventory.Container{Name: "traefik", ImageRef: "traefik:v3.1.0", ImageDigest: dig, State: "running",
		ScanRef: "reg/traefik@" + dig, ImageSource: "https://github.com/traefik/traefik"}
	finding := ifnd("CVE-2026-1", "busybox", "1.36.1-r0", "HIGH", "1.36.1-r1")
	e.snap(host("h1", ctr))
	e.scan(dig, nil, finding)

	sync := func() {
		t.Helper()
		if err := e.s.SyncUpstreamWait(e.ctx, atNewest); err != nil {
			t.Fatal(err)
		}
	}
	release := func(v string) {
		t.Helper()
		if err := e.s.SaveRelease(e.ctx, "traefik/traefik", v, "release"); err != nil {
			t.Fatal(err)
		}
		sync()
	}
	check := func(step string, waiting bool) {
		t.Helper()
		fixable, waits := 1, 0
		if waiting {
			fixable, waits = 0, 1
		}
		if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE fixed_version<>''`); n != fixable {
			t.Fatalf("%s: fixable findings = %d, want %d", step, n, fixable)
		}
		if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE waiting_fix='1.36.1-r1'`); n != waits {
			t.Fatalf("%s: waiting findings = %d, want %d", step, n, waits)
		}
		if n := e.count(`SELECT COUNT(*) FROM funnel_images`); n != fixable {
			t.Fatalf("%s: image updates = %d, want %d", step, n, fixable)
		}
		d, err := e.s.ImageDetailScoped(e.ctx, AllScope, dig, "", false, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		if d.Total != 1 || len(d.Findings) != 1 || (d.Findings[0].Waiting != "") != waiting {
			t.Fatalf("%s: image page total %d findings %+v: a waiting finding stays counted", step, d.Total, d.Findings)
		}
		bad, err := e.s.VerifyAggregates(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(bad) > 0 {
			t.Fatalf("%s: VerifyAggregates: %v", step, bad)
		}
		e.verify(step)
	}
	overdue := func(step string, want int) {
		t.Helper()
		o, err := e.s.OverdueImagesScoped(e.ctx, AllScope, slaDays)
		if err != nil {
			t.Fatal(err)
		}
		if o.Total != want {
			t.Fatalf("%s: overdue = %d, want %d", step, o.Total, want)
		}
	}

	sync()
	check("no release known", false)
	release("v3.1.0")
	check("on the newest release", true)

	e.clock = e.clock.Add(10 * 24 * time.Hour)
	sync()
	check("release check too old", false)
	release("v3.1.0")
	check("release read again", true)
	overdue("waiting", 0)
	e.tick()
	e.scan(dig, nil, finding)
	check("rescan", true)

	e.tick()
	release("v3.2.0")
	check("newer release", false)
	overdue("the clock starts when the fix can be applied", 0)
	e.clock = e.clock.Add(8 * 24 * time.Hour)
	overdue("after the limit", 1)

	release("v3.1.0")
	check("waiting again", true)

	// a second container of the image that is not counted main software: unknown, so fixable
	other := ctr
	other.Name, other.ImageSource = "other", ""
	e.snap(host("h1", ctr), host("h2", other))
	sync()
	if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE waiting_fix<>''`); n != 0 {
		t.Fatalf("unknown container: %d findings wait, want 0", n)
	}

	// a rebuild of the same tag without the finding: a pull fixes it
	e.snap(host("h1", ctr))
	sync()
	check("alone again", true)
	rebuilt := ctr
	rebuilt.ImageDigest, rebuilt.ScanRef = imgDig(1), "reg/traefik@"+imgDig(1)
	e.snap(host("h1", ctr), host("h2", rebuilt))
	e.scan(imgDig(1), nil)
	sync()
	if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND fixed_version<>''`, dig); n != 1 {
		t.Fatalf("clean rebuild: fixable findings = %d, want 1", n)
	}

	e.snap(host("h1", ctr))
	sync()
	check("rebuild gone", true)
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{})
	sync()
	check("update check off", false)
}

// The fix is only in the distro package, and a newer image of the repository still has the old package: there
// is no image to pull, without any release check.
func TestUpstreamWaitNewerImage(t *testing.T) {
	e := newImgEnv(t, true)
	atNewest := func(MainSoftware) bool { return false }
	ctr := func(i int, ref string) inventory.Container {
		return inventory.Container{Name: "traefik", ImageRef: ref, ImageDigest: imgDig(i), State: "running",
			ScanRef: "reg/traefik@" + imgDig(i)}
	}
	old, newer := ctr(0, "traefik:v3.7.23"), ctr(1, "docker.io/library/traefik:v3.8.3")
	// An Alpine OS package as the scanner delivers it: ecosystem "os" (the scanner names no package format).
	finding := ifnd("CVE-2026-1", "busybox", "1.38.0-r9", "HIGH", "1.38.0-r12")
	finding.Ecosystem = EcoOS
	lang := ifnd("CVE-2026-2", "golang.org/x/net", "0.1.0", "HIGH", "0.2.0")
	lang.Ecosystem = "golang"
	sync := func() {
		t.Helper()
		if err := e.s.SyncUpstreamWait(e.ctx, atNewest); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, waiting bool) {
		t.Helper()
		sync()
		// the rule only fires for OS packages: the stored value must be the OS ecosystem, or it never fires
		if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND vuln_id='CVE-2026-1' AND ecosystem=?`, imgDig(0), EcoOS); n != 1 {
			t.Fatalf("%s: the Alpine OS package finding is not stored with ecosystem %q", step, EcoOS)
		}
		want := 0
		if waiting {
			want = 1
		}
		if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND vuln_id='CVE-2026-1' AND fixed_version='' AND waiting_fix='1.38.0-r12'`, imgDig(0)); n != want {
			t.Fatalf("%s: waiting findings = %d, want %d", step, n, want)
		}
		if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND vuln_id='CVE-2026-1' AND fixed_version='1.38.0-r12'`, imgDig(0)); n != 1-want {
			t.Fatalf("%s: fixable findings = %d, want %d", step, n, 1-want)
		}
		// never clean: both findings stay counted, and the language finding stays fixable
		d, err := e.s.ImageDetailScoped(e.ctx, AllScope, imgDig(0), "", false, 0, 50)
		if err != nil {
			t.Fatal(err)
		}
		if d.Total == 0 || e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=?`, imgDig(0)) != 2 {
			t.Fatalf("%s: image page total = %d, want both findings open", step, d.Total)
		}
		if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND vuln_id='CVE-2026-2' AND fixed_version<>''`, imgDig(0)); n != 1 {
			t.Fatalf("%s: language finding is not fixable", step)
		}
		bad, err := e.s.VerifyAggregates(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(bad) > 0 {
			t.Fatalf("%s: VerifyAggregates: %v", step, bad)
		}
		e.verify(step)
	}

	e.snap(host("h1", old))
	e.scan(imgDig(0), nil, finding, lang)
	check("no newer image known", false)

	e.snap(host("h1", old), host("h2", newer))
	check("newer image not scanned yet", false)
	e.tick()
	e.scan(imgDig(1), nil, finding, lang)
	check("newer image still vulnerable", true)
	if n := e.count(`SELECT COUNT(*) FROM image_findings WHERE digest=? AND waiting_fix<>''`, imgDig(1)); n != 0 {
		t.Fatalf("the newest image waits without a release check: %d findings", n)
	}
	e.tick()
	e.scan(imgDig(0), nil, finding, lang)
	check("rescan of the old image", true)

	e.tick()
	e.scan(imgDig(1), nil, lang)
	check("newer image fixed", false)
	e.tick()
	e.scan(imgDig(1), nil, finding, lang)
	check("newer image vulnerable again", true)

	third := ctr(2, "traefik:v3.9.0")
	e.snap(host("h1", old), host("h2", newer), host("h3", third))
	e.tick()
	e.scan(imgDig(2), nil)
	check("one of two newer images fixed", false)

	// another repository or another variant of the tag says nothing
	for _, ref := range []string{"other/traefik:v3.8.3", "traefik:v3.8.3-windowsservercore"} {
		e.snap(host("h1", old), host("h2", ctr(1, ref)))
		check(ref, false)
	}

	// the release check knows a release that no scanned image has
	e.s.SetAdvisoryPolicy(AdvisoryPolicy{Enabled: true, Interval: time.Hour, UpdateCheck: true})
	withSource := old
	withSource.ImageSource = "https://github.com/traefik/traefik"
	e.snap(host("h1", withSource), host("h2", newer))
	for _, step := range []struct {
		release string
		waiting bool
	}{{"v3.8.3", true}, {"v3.9.0", false}} {
		if err := e.s.SaveRelease(e.ctx, "traefik/traefik", step.release, "release"); err != nil {
			t.Fatal(err)
		}
		check("latest release "+step.release, step.waiting)
	}
}
