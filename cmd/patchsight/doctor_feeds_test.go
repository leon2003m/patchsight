package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/digest"
	"patchsight/internal/store"
)

func cryptoOn(c *config.Config) {
	off := false
	c.Crypto.Enabled, c.Crypto.NetworkProbe = true, &off
	c.Crypto.Interval.Duration = 24 * time.Hour
}

func cryptoFacts(mut func(*store.DoctorFacts)) *store.DoctorFacts {
	f := store.DoctorFacts{MigrationsApplied: 5, MigrationsKnown: 5, MigrationLast: "0005_x.sql", Hosts: 2, HostsWithInventory: 2,
		NewestInventory: docNow, Findings: 1, LastScan: docNow, CryptoRunEnd: docNow.Add(-time.Hour), CryptoOwners: 3, CryptoLow: 1}
	mut(&f)
	return &f
}

func runCheck(t *testing.T, c docCase, name string) docCheck {
	t.Helper()
	for _, ch := range doctorRun(context.Background(), c.env(), "cfg.toml") {
		if ch.Name == name {
			return ch
		}
	}
	t.Fatalf("no check %q", name)
	return docCheck{}
}

func TestDoctorCryptoOfflineAndExcluded(t *testing.T) {
	cases := []struct {
		name  string
		facts func(*store.DoctorFacts)
		want  string
		in    []string
	}{
		{"offline hosts give no warning", func(f *store.DoctorFacts) {
			f.CryptoOffline, f.CryptoOfflineNames = 2, []string{"parked-a", "parked-b"}
		}, docOK, []string{"0 not covered", "2 offline [parked-a, parked-b]"}},
		{"running host without a port stays a warning", func(f *store.DoctorFacts) {
			f.CryptoUnknown = 1
			f.CryptoNotCovered = []store.CryptoNotCovered{{OwnerKind: store.CryptoOwnerHost, Owner: "web1", Status: store.CryptoHostNoPort, Probed: 3}}
		}, docWarn, []string{"1 not covered", "web1"}},
		{"excluded host is listed, no warning", func(f *store.DoctorFacts) {
			f.CryptoExcluded, f.CryptoExcludedNames = 1, []string{"lab1"}
		}, docOK, []string{"1 excluded [lab1]"}},
		{"more offline hosts than names", func(f *store.DoctorFacts) {
			f.CryptoOffline, f.CryptoOfflineNames = 12, []string{"a"}
		}, docOK, []string{"12 offline [a; and 11 more]"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ch := runCheck(t, docCase{name: c.name, mutate: cryptoOn, facts: cryptoFacts(c.facts)}, "cryptography")
			for _, s := range c.in {
				if !strings.Contains(ch.Fact, s) {
					t.Errorf("fact %q lacks %q", ch.Fact, s)
				}
			}
			if ch.Status != c.want {
				t.Errorf("status %s, want %s", ch.Status, c.want)
			}
		})
	}
}

func TestDoctorFeeds(t *testing.T) {
	good := docNow.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	old := docNow.Add(-5 * 24 * time.Hour).Format(time.RFC3339Nano)
	exploitOn := func(c *config.Config) {
		c.Exploit.KEVURL, c.Exploit.EPSSURL = "https://kev.example.org/k.json", "https://epss.example.net/e.csv.gz"
		c.Exploit.Refresh.Duration = 24 * time.Hour
	}
	vendorOn := func(c *config.Config) {
		c.Vendor.DebianURL, c.Vendor.RedHatURL = "https://deb.example.org/j", "https://rh.example.com/api"
		c.Vendor.Refresh.Duration = 24 * time.Hour
	}
	fwOn := func(c *config.Config) {
		c.Firmware.Enabled = true
		c.Firmware.AgentMaxAge.Duration = 72 * time.Hour
	}
	archOn := func(c *config.Config) {
		c.Arch.URL = "https://security.archlinux.org/issues/all.json"
		c.Arch.Refresh.Duration = 24 * time.Hour
	}
	vexOn := func(c *config.Config) {
		c.Trivy.Enabled = true
		c.VEX.Enabled, c.VEX.Sources = true, []string{"repo"}
		c.VEX.RepoURLs = []string{"https://vex.example.org/hub"}
		c.VEX.Refresh.Duration = 24 * time.Hour
	}
	covGitOn := func(c *config.Config) {
		c.UpdateCoverage.Enabled = true
		c.UpdateCoverage.GitInventories = []string{"inventories/prod.ini"}
		c.UpdateCoverage.Refresh.Duration = 24 * time.Hour
		c.PlaybookRepo.APIURL = "https://git.example.org"
	}
	digestOn := func(c *config.Config) {
		c.Notify.Enabled, c.Notify.Digest.Enabled = true, true
	}
	withFacts := func(mut func(*store.DoctorFacts)) *store.DoctorFacts { return cryptoFacts(mut) }
	cases := []struct {
		name   string
		check  string
		mutate func(*config.Config)
		facts  *store.DoctorFacts
		want   string
		in     []string
	}{
		{"exploit off", "feed-exploit", nil, nil, docOK, []string{"not configured"}},
		{"vendor off", "feed-vendor", nil, nil, docOK, []string{"not configured"}},
		{"firmware off", "feed-firmware", nil, nil, docOK, []string{"not configured"}},
		{"exploit ok", "feed-exploit", exploitOn, withFacts(func(f *store.DoctorFacts) {
			f.ExploitFeeds = map[string]store.FeedState{store.FeedKEV: {LastOK: good}, store.FeedEPSS: {LastOK: good}}
		}), docOK, []string{"KEV: ok", "EPSS: ok"}},
		{"exploit stale names the host", "feed-exploit", exploitOn, withFacts(func(f *store.DoctorFacts) {
			f.ExploitFeeds = map[string]store.FeedState{store.FeedKEV: {LastOK: good}, store.FeedEPSS: {LastOK: old}}
		}), docWarn, []string{"EPSS: stale", "egress to epss.example.net"}},
		{"exploit never fetched", "feed-exploit", exploitOn, withFacts(func(f *store.DoctorFacts) {}), docWarn, []string{"KEV: never fetched", "egress to kev.example.org"}},
		{"exploit failing", "feed-exploit", exploitOn, withFacts(func(f *store.DoctorFacts) {
			f.ExploitFeeds = map[string]store.FeedState{store.FeedKEV: {LastOK: good, Error: "dial tcp: i/o timeout"}, store.FeedEPSS: {LastOK: good}}
		}), docWarn, []string{"last try failed: dial tcp", "egress or DNS to kev.example.org"}},
		{"vendor ok", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}, store.VendorRedHat: {LastOK: good}}
		}), docOK, []string{"Debian: ok", "Red Hat: ok"}},
		{"vendor failing", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}, store.VendorRedHat: {LastOK: old, Error: "HTTP 503"}}
		}), docWarn, []string{"Red Hat: stale", "HTTP 503 from https://rh.example.com/api"}},
		{"vendor per-CVE state from the cache (prod)", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 120}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 100, Known: 100, NotFound: 10, Pending: 20, NewestOK: good, NewestTry: good}}
		}), docOK, []string{"Red Hat: ok", "100 CVEs queried (10 not found (404))", "20 still to ask"}},
		{"vendor per-CVE all 404", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 120}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 60, Known: 60, NotFound: 60, NewestOK: good, NewestTry: good}}
		}), docWarn, []string{"60 of 60 CVEs gave HTTP 404", "base URL https://rh.example.com/api may be wrong"}},
		{"vendor per-CVE empty answers are no 404", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 120}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 100, Known: 100, NotFound: 0, NewestOK: good, NewestTry: good}}
		}), docOK, []string{"Red Hat: ok", "100 CVEs queried"}},
		{"vendor per-CVE old rows are unknown", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 120}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 100, Known: 0, NotFound: 0, NewestOK: good, NewestTry: good}}
		}), docOK, []string{"Red Hat: ok"}},
		{"vendor per-CVE few 404 below threshold", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 5}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 5, Known: 5, NotFound: 5, NewestOK: good, NewestTry: good}}
		}), docOK, []string{"Red Hat: ok"}},
		{"vendor per-CVE failing", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 30}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 25, Failed: 3, NewestOK: good, NewestTry: good, LastError: "download: HTTP 429", ErrorAt: good + "9"}}
		}), docWarn, []string{"3 failed", "download: HTTP 429", "3 of 28 queries failed", "HTTP 429 from https://rh.example.com/api"}},
		{"vendor per-CVE few failed is ok", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2517}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 2503, Failed: 14, NewestOK: good, NewestTry: good, LastError: "download: context deadline exceeded", ErrorAt: good + "9", FailedNeverOK: 14}}
		}), docOK, []string{"Red Hat: ok", "2503 CVEs queried", "14 failed", "retried next round", "context deadline exceeded"}},
		{"vendor per-CVE high failed share", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2000}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 1900, Failed: 100, NewestOK: good, NewestTry: good, LastError: "download: context deadline exceeded", ErrorAt: good + "9"}}
		}), docWarn, []string{"100 of 2000 queries failed", "egress or DNS to rh.example.com"}},
		{"vendor per-CVE persistent failures", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2000}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 1990, Failed: 2, NewestOK: good, NewestTry: good, LastError: "download: HTTP 500", ErrorAt: good + "9", FailedOldestOK: old}}
		}), docWarn, []string{"some CVEs keep failing", "HTTP 500 from"}},
		{"vendor per-CVE whole round failed", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2000}
			older := docNow.Add(-30 * time.Hour).Format(time.RFC3339Nano)
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 1990, Failed: 1, NewestOK: older, NewestTry: good, LastError: "download: HTTP 503", ErrorAt: good}}
		}), docWarn, []string{"no query worked in the last refresh time", "HTTP 503 from"}},
		{"vendor per-CVE stale", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2000}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 1990, NewestOK: old, NewestTry: old}}
		}), docWarn, []string{"Red Hat: stale", "egress to rh.example.com"}},
		{"vendor per-CVE slow answers with progress are ok", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			slow := store.SlowAnswerPrefix + "download: no data for 1m30s: context deadline exceeded"
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2000}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 100, Failed: 18, Slow: 18, NewestOK: good, NewestTry: good, LastError: slow, ErrorAt: good + "9"}}
		}), docOK, []string{"18 failed", "slow answers from rh.example.com; PatchSight retries these CVEs later"}},
		{"vendor per-CVE slow answers without progress warn", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			slow := store.SlowAnswerPrefix + "download: no data for 1m30s: context deadline exceeded"
			older := docNow.Add(-30 * time.Hour).Format(time.RFC3339Nano)
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 2000}
			f.VendorCVE = map[string]store.VendorCVEStats{store.VendorRedHat: {OK: 100, Failed: 18, Slow: 18, NewestOK: older, NewestTry: good, LastError: slow, ErrorAt: good}}
		}), docWarn, []string{"no query worked in the last refresh time", "[slow answers from rh.example.com; PatchSight retries these CVEs later]"}},
		{"vendor Debian whole-feed error still warns", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good, Error: "download: context deadline exceeded"}}
		}), docWarn, []string{"Debian: ok", "last try failed", "egress or DNS to deb.example.org"}},
		{"vendor idle (a)", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
		}), docOK, []string{"Debian: ok", "Red Hat: idle, no Red Hat host with findings"}},
		{"vendor never fetched with work (b)", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}}
			f.VendorWork = map[string]int{store.VendorRedHat: 4}
		}), docWarn, []string{"Red Hat: never fetched", "egress to rh.example.com"}},
		{"vendor network error (c)", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}, store.VendorRedHat: {LastOK: good, Error: "dial tcp: lookup rh.example.com: no such host"}}
		}), docWarn, []string{"last try failed", "egress or DNS to rh.example.com"}},
		{"vendor HTTP 403 (c)", "feed-vendor", vendorOn, withFacts(func(f *store.DoctorFacts) {
			f.VendorFeeds = map[string]store.VendorState{store.VendorDebian: {LastOK: good}, store.VendorRedHat: {LastOK: good, Error: "download: HTTP 403"}}
		}), docWarn, []string{"HTTP 403 from https://rh.example.com/api"}},
		{"arch off", "feed-arch", nil, nil, docOK, []string{"not configured"}},
		{"arch never fetched", "feed-arch", archOn, withFacts(func(f *store.DoctorFacts) {}), docWarn, []string{"Arch: never fetched", "egress to security.archlinux.org"}},
		{"arch ok", "feed-arch", archOn, withFacts(func(f *store.DoctorFacts) { f.ArchFeed = store.FeedState{LastOK: good, Rows: 4321} }), docOK, []string{"Arch: ok", "3h", "4321 groups"}},
		{"arch stale", "feed-arch", archOn, withFacts(func(f *store.DoctorFacts) { f.ArchFeed = store.FeedState{LastOK: old} }), docWarn, []string{"Arch: stale", "egress to security.archlinux.org"}},
		{"coverage git off", "feed-coverage-git", nil, nil, docOK, []string{"not configured"}},
		{"coverage git never read", "feed-coverage-git", covGitOn, withFacts(func(f *store.DoctorFacts) {}), docWarn, []string{"Update coverage (Git): never fetched"}},
		{"coverage git ok", "feed-coverage-git", covGitOn, withFacts(func(f *store.DoctorFacts) { f.CoverageGit = store.FeedState{LastOK: good} }), docOK, []string{"Update coverage (Git): ok"}},
		{"coverage git last read failed", "feed-coverage-git", covGitOn, withFacts(func(f *store.DoctorFacts) {
			f.CoverageGit = store.FeedState{LastOK: good, Error: "reading inventory file inventories/prod.ini from the repository: not found (HTTP 404)"}
		}), docWarn, []string{"last try failed", "HTTP 404"}},
		{"vex off", "feed-vex", nil, nil, docOK, []string{"not configured"}},
		{"vex never fetched", "feed-vex", vexOn, withFacts(func(f *store.DoctorFacts) {}), docWarn, []string{"VEX: never fetched", "egress to vex.example.org"}},
		{"vex ok", "feed-vex", vexOn, withFacts(func(f *store.DoctorFacts) { f.VEXFeed = store.FeedState{LastOK: good} }), docOK, []string{"VEX: ok", "3h"}},
		{"vex stale", "feed-vex", vexOn, withFacts(func(f *store.DoctorFacts) { f.VEXFeed = store.FeedState{LastOK: old} }), docWarn, []string{"VEX: stale"}},
		{"vex last try failed", "feed-vex", vexOn, withFacts(func(f *store.DoctorFacts) { f.VEXFeed = store.FeedState{LastOK: good, Error: "boom"} }), docWarn, []string{"last try failed: boom"}},
		{"digest off", "digest", nil, nil, docOK, []string{"not configured"}},
		{"digest clean", "digest", digestOn, withFacts(func(f *store.DoctorFacts) {}), docOK, []string{"no failed send"}},
		{"digest retrying", "digest", digestOn, withFacts(func(f *store.DoctorFacts) {
			f.DigestTries = map[string]store.DigestTry{"email": {Week: digest.Week(docNow), Tries: 3, Last: docNow.Add(-time.Hour)}}
		}), docWarn, []string{"email: 3 failed sends", "still retrying"}},
		{"digest old failures are not shown", "digest", digestOn, withFacts(func(f *store.DoctorFacts) {
			f.DigestTries = map[string]store.DigestTry{"email": {Week: digest.Week(docNow) - 1, Tries: 3, Last: docNow.Add(-9 * 24 * time.Hour)}}
		}), docOK, []string{"no failed send"}},
		{"digest lost week", "digest", digestOn, withFacts(func(f *store.DoctorFacts) {
			f.DigestLost = map[string]int64{"matrix": digest.Week(docNow) - 1}
		}), docWarn, []string{"matrix: the digest of the week of", "never sent"}},
		{"digest long ago lost week", "digest", digestOn, withFacts(func(f *store.DoctorFacts) {
			f.DigestLost = map[string]int64{"matrix": digest.Week(docNow) - 10}
		}), docOK, []string{"no failed send"}},
		{"firmware ok", "feed-firmware", fwOn, withFacts(func(f *store.DoctorFacts) { f.FirmwareNewest = docNow.Add(-2 * time.Hour) }), docOK, []string{"2h old"}},
		{"firmware stale", "feed-firmware", fwOn, withFacts(func(f *store.DoctorFacts) { f.FirmwareNewest = docNow.Add(-10 * 24 * time.Hour) }), docWarn, []string{"10d"}},
		{"firmware no data", "feed-firmware", fwOn, withFacts(func(f *store.DoctorFacts) {}), docWarn, []string{"no host has sent"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ch := runCheck(t, docCase{name: c.name, mutate: c.mutate, facts: c.facts}, c.check)
			if ch.Status != c.want {
				t.Errorf("status %s, want %s (%s)", ch.Status, c.want, ch.Fact)
			}
			if ch.Status != docOK && ch.Next == "" {
				t.Error("warning without a next step")
			}
			for _, s := range c.in {
				if !strings.Contains(ch.Fact, s) {
					t.Errorf("fact %q lacks %q", ch.Fact, s)
				}
			}
		})
	}
}
