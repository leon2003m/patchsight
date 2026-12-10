package store

import (
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// TestActivityLiveEqualsRecountRandom: random scans (CVEs coming and going on
// several packages, package changes that close rows as fixed, scans that cannot
// close, time steps of 0 s up to a day so rows touch) must leave the live
// counters of daily_host_activity equal to the recount from finding_life.
func TestActivityLiveEqualsRecountRandom(t *testing.T) {
	t.Parallel()
	steps := []time.Duration{0, 0, time.Second, time.Minute, time.Hour, 26 * time.Hour}
	for seed := int64(1); seed <= 12; seed++ {
		rng := rand.New(rand.NewSource(seed))
		e := newLifeEnv(t, "h1")
		pkgs := []string{"linux-image", "linux-headers", "libx"}
		ver := map[string]string{"linux-image": "6.1.0", "linux-headers": "6.1.0", "libx": "1.0"}
		var log []string
		for step := 0; step < 25; step++ {
			e.advance(steps[rng.Intn(len(steps))])
			if rng.Intn(3) == 0 { // a package upgrade the scanner can match to a close
				p := pkgs[rng.Intn(len(pkgs))]
				nv := fmt.Sprintf("%s.%d", ver[p], step)
				e.addChange("h1", p, "src-"+p, ver[p], nv, e.clock.Add(-time.Duration(rng.Intn(3))*time.Second))
				ver[p] = nv
				log = append(log, "change "+p)
			}
			if rng.Intn(10) == 0 { // the host leaves, is swept after the grace period and returns
				e.snapshot()
				e.advance(8 * 24 * time.Hour)
				if _, err := e.s.HistorySweepGone(e.ctx); err != nil {
					t.Fatal(err)
				}
				e.snapshot("h1")
				log = append(log, "gone, swept, back")
			}
			if rng.Intn(8) == 0 { // a past rollout that the backfill adds as a closed life
				c := fmt.Sprintf("CVE-2026-%04d", rng.Intn(3))
				created := e.clock.Add(-time.Duration(2+rng.Intn(5)) * time.Hour)
				e.addPastFix("h1", true, created, created.Add(time.Hour), pt(c, "libx", "0.9", "1.0"))
				if _, err := e.s.HistoryBackfillPast(e.ctx); err != nil {
					t.Fatal(err)
				}
				log = append(log, "backfill "+c)
			}
			removed := ""
			if rng.Intn(5) == 0 { // a package is removed: its rows close as removed, maybe in the same second as fixed ones
				removed = pkgs[rng.Intn(len(pkgs))]
				e.addChange("h1", removed, "src-"+removed, ver[removed], "", e.clock.Add(-time.Second))
				log = append(log, "remove "+removed)
			}
			var fs []Finding
			for _, p := range pkgs {
				if p == removed {
					continue
				}
				for c := 0; c < 3; c++ {
					if rng.Intn(2) == 0 {
						fs = append(fs, lf("h1", fmt.Sprintf("CVE-2026-%04d", c), p, ver[p]))
					}
				}
			}
			var limits []string
			if rng.Intn(6) == 0 {
				limits = []string{"limit"}
			}
			e.scan("h1", true, limits, fs...)
			log = append(log, fmt.Sprintf("scan %d findings limits=%v", len(fs), limits))
			if bad, err := e.s.VerifyHistory(e.ctx); err != nil || len(bad) > 0 {
				t.Fatalf("seed %d step %d: %v %v\n%v", seed, step, bad, err, log)
			}
		}
	}
}
