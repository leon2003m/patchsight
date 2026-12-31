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
