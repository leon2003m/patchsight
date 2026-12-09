package main

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/store"
)

// A feed check reads the refresh state the store keeps. It never opens a network connection: the
// doctor must work where the egress is blocked, and say which host to open.

// feedLine is the state of one feed: what it says and whether it is a problem.
type feedLine struct {
	text string
	warn bool
}

// urlHost returns the host name of a feed URL, for the egress rule. "" = not a URL.
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// feedState judges one feed: OK when the last fetch worked and is not older than twice the
// refresh time, WARN when it never worked, is old, or the last try failed.
func feedState(name, rawURL, lastOK, lastTry, lastErr string, refresh time.Duration, now time.Time) feedLine {
	var l feedLine
	host := urlHost(rawURL)
	if host == "" {
		host = "the feed host"
	}
	switch ok, err := time.Parse(time.RFC3339Nano, lastOK); {
	case lastOK == "" || err != nil:
		l.warn = true
		l.text = name + ": never fetched"
		if lastTry != "" {
			l.text += " (last try " + lastTry + ")"
		}
	case now.Sub(ok) > 2*refresh:
		l.warn = true
		l.text = fmt.Sprintf("%s: stale, last fetch %s ago (refresh every %s)", name, age(now.Sub(ok)), refresh)
	default:
		l.text = fmt.Sprintf("%s: ok, last fetch %s ago", name, age(now.Sub(ok)))
	}
	if lastErr != "" {
		l.warn = true
		l.text += "; last try failed: " + oneLine(lastErr)
	}
	if l.warn {
		l.text += " [" + feedHint(rawURL, host, lastErr) + "]"
	}
	return l
}

// feedHint names the likely cause of a feed problem. Egress and DNS only for network errors; an HTTP
// status error names the status and the URL base (the host answered, so the network is open).
func feedHint(rawURL, host, lastErr string) string {
	e := strings.ToLower(lastErr)
	if m := httpStatusRe.FindStringSubmatch(lastErr); m != nil {
		base := host
		if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
			base = u.Scheme + "://" + u.Host + strings.TrimRight(u.Path, "/")
		}
		return "HTTP " + m[1] + " from " + base + ": check the URL and the access rules of the source"
	}
	for _, k := range []string{"dial", "timeout", "deadline exceeded", "no such host", "lookup ", "tls", "x509", "certificate", "connection refused", "connection reset", "unreachable", "eof"} {
		if strings.Contains(e, k) {
			return "egress or DNS to " + host
		}
	}
	if lastErr != "" {
		return "feed host " + host + ", see the error"
	}
	return "egress to " + host
}

var httpStatusRe = regexp.MustCompile(`HTTP (\d{3})`)

// feedsCheck joins the lines of one check. A line that is a problem makes it a WARN.
func feedsCheck(what string, lines []feedLine, hint string) docCheck {
	texts := make([]string, len(lines))
	warn := false
	for i, l := range lines {
		texts[i], warn = l.text, warn || l.warn
	}
	d := docCheck{Status: docOK, Fact: what + ": " + strings.Join(texts, "; ")}
	if warn {
		d.Status = docWarn
		d.Next = hint
	}
	return d
}

// exploitFeedsCheck reports the KEV and EPSS feeds ([exploit]). An empty URL = that feed is off.
func exploitFeedsCheck(c config.Exploit, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if c.KEVURL == "" && c.EPSSURL == "" {
		return docCheck{Status: docOK, Fact: "exploit feeds (KEV, EPSS): not configured ([exploit] kev_url and epss_url are empty)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "exploit feeds are on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	var lines []feedLine
	for _, s := range []struct{ name, url, key string }{{"KEV", c.KEVURL, store.FeedKEV}, {"EPSS", c.EPSSURL, store.FeedEPSS}} {
		if s.url == "" {
			continue
		}
		st := f.ExploitFeeds[s.key]
		lines = append(lines, feedState(s.name, s.url, st.LastOK, st.LastTry, st.Error, c.Refresh.Duration, now))
	}
	return feedsCheck("exploit feeds", lines, "Read the hint in brackets: network errors name egress or DNS, HTTP errors name the status and the URL. Then wait one refresh time (docs/RUNBOOK.md, doctor).")
}

// vendorFeedsCheck reports the vendor verdict sources ([vendor]): Debian, Red Hat, Ubuntu.
func vendorFeedsCheck(c config.Vendor, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	srcs := []struct{ name, url, key string }{{"Debian", c.DebianURL, store.VendorDebian}, {"Red Hat", c.RedHatURL, store.VendorRedHat}, {"Ubuntu", c.UbuntuURL, store.VendorUbuntu}}
	on := false
	for _, s := range srcs {
		on = on || s.url != ""
	}
	if !on {
		return docCheck{Status: docOK, Fact: "vendor feeds (Debian, Red Hat, Ubuntu): not configured ([vendor] urls are empty)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "vendor feeds are on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	var lines []feedLine
	for _, s := range srcs {
		if s.url == "" {
			continue
		}
		st := f.VendorFeeds[s.key]
		l := feedState(s.name, s.url, st.LastOK, st.LastTry, st.Error, c.Refresh.Duration, now)
		cs := f.VendorCVE[s.key]
		if s.key != store.VendorDebian && cs.OK+cs.Failed > 0 {
			l = perCVELine(s.name, s.url, cs, c.Refresh.Duration, now)
		}
		work := f.VendorWork[s.key]
		if s.key == store.VendorDebian && len(c.DebianReleases) > 0 {
			work++ // configured releases are fetched without a host
		}
		if l.warn && work == 0 && st.Error == "" && cs.OK+cs.Failed == 0 {
			// Nothing to ask: the refresher fetches nothing and writes no state. This is no gap.
			what := "no " + s.name + " host"
			if s.key != store.VendorDebian {
				what += " with findings"
			}
			l = feedLine{text: s.name + ": idle, " + what}
		}
		lines = append(lines, l)
	}
	return feedsCheck("vendor feeds", lines, "Read the hint in brackets: network errors name egress or DNS, HTTP errors name the status and the URL. Then wait one refresh time (docs/RUNBOOK.md, doctor).")
}

// noDataMin is the number of CVE answers (of known type) from which a source with (almost) only HTTP 404
// is suspect; noDataPercent is the share of 404 answers that counts as "almost all".
const (
	noDataMin     = 20
	noDataPercent = 95
)

// perCVELine judges a per-CVE source (Red Hat, Ubuntu) from vendor_cve_cache: these sources write no
// vendor_feeds row. A source that answers empty (HTTP 404) for almost every CVE is a WARN: the base
// URL may be wrong, and every CVE would look clean without an error.
func perCVELine(name, rawURL string, cs store.VendorCVEStats, refresh time.Duration, now time.Time) feedLine {
	lastErr := ""
	if cs.LastError != "" && cs.ErrorAt > cs.NewestOK { // an error older than the newest success was retried
		lastErr = cs.LastError
	}
	l := feedState(name, rawURL, cs.NewestOK, cs.NewestTry, lastErr, refresh, now)
	if cs.OK > 0 {
		l.text += fmt.Sprintf(", %d CVEs queried", cs.OK)
		if cs.NotFound > 0 {
			l.text += fmt.Sprintf(" (%d not found (404))", cs.NotFound)
		}
	}
	if cs.Failed > 0 {
		l.text += fmt.Sprintf(", %d failed", cs.Failed)
	}
	if cs.Pending > 0 {
		l.text += fmt.Sprintf(", %d still to ask", cs.Pending)
	}
	if cs.Known >= noDataMin && cs.NotFound*100 >= noDataPercent*cs.Known {
		l.warn = true
		l.text += fmt.Sprintf("; %d of %d CVEs gave HTTP 404: the base URL %s may be wrong", cs.NotFound, cs.Known, rawURL)
	}
	return l
}

// archFeedCheck reports the Arch Linux Security Tracker ([arch]). It is a WARN when the feed was never
// fetched, even if no Arch Linux host exists: a silent gap is worse than a false alarm.
func archFeedCheck(c config.Arch, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if c.URL == "" {
		return docCheck{Status: docOK, Fact: "Arch Security Tracker: not configured ([arch] url is empty)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "Arch Security Tracker is on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	st := f.ArchFeed
	l := feedState("Arch", c.URL, st.LastOK, st.LastTry, st.Error, c.Refresh.Duration, now)
	if !l.warn {
		l.text += fmt.Sprintf(", %d groups", st.Rows)
	}
	return feedsCheck("Arch Security Tracker", []feedLine{l}, "Read the hint in brackets: network errors name egress or DNS, HTTP errors name the status and the URL. Then wait one refresh time. Without tracker data an Arch Linux host is not covered (docs/RUNBOOK.md, doctor).")
}

// firmwareFeedCheck reports the firmware data. It has no outbound feed: the hosts send it in the
// Zabbix item patchsight.firmware, so the check names the item, not an egress host.
func firmwareFeedCheck(c config.Firmware, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if !c.Enabled {
		return docCheck{Status: docOK, Fact: "firmware inventory: not configured ([firmware] enabled = false)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "firmware inventory is on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	next := "Check the Zabbix item patchsight.firmware on the physical hosts and the agent part (docs/FIRMWARE.md)."
	if f.FirmwareNewest.IsZero() {
		return docCheck{Status: docWarn, Fact: "firmware inventory is on and no host has sent firmware data yet", Next: next}
	}
	a := now.Sub(f.FirmwareNewest)
	if a > c.AgentMaxAge.Duration {
		return docCheck{Status: docWarn, Fact: fmt.Sprintf("firmware inventory: newest host data is %s old (limit %s)", age(a), c.AgentMaxAge.Duration), Next: next}
	}
	return docCheck{Status: docOK, Fact: "firmware inventory: newest host data is " + age(a) + " old"}
}
