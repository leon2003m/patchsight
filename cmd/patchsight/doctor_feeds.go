package main

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"patchsight/internal/config"
	"patchsight/internal/digest"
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
	l := feedBase(name, lastOK, lastTry, refresh, now)
	if lastErr != "" {
		l.warn = true
		l.text += "; last try failed: " + oneLine(lastErr)
	}
	if l.warn {
		l.text += " [" + feedHint(rawURL, urlHost(rawURL), lastErr) + "]"
	}
	return l
}

// feedBase judges the age of the last fetch: never fetched and stale are a WARN. It adds no hint.
func feedBase(name, lastOK, lastTry string, refresh time.Duration, now time.Time) feedLine {
	var l feedLine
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
	return l
}

// slowHint is the text for CVE documents that the source delivers too slowly.
func slowHint(host string) string {
	if host == "" {
		host = "the feed host"
	}
	return "slow answers from " + host + "; PatchSight retries these CVEs later"
}

// feedHint names the likely cause of a feed problem. Egress and DNS only for network errors; an HTTP
// status error names the status and the URL base (the host answered, so the network is open), and a slow
// per-CVE answer names the host as slow.
func feedHint(rawURL, host, lastErr string) string {
	if strings.HasPrefix(lastErr, store.SlowAnswerPrefix) {
		return slowHint(host)
	}
	if host == "" {
		host = "the feed host"
	}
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

// A per-CVE source asks every CVE alone, so a few single queries fail now and then (a timeout). A fresh
// source with a small share of failed CVEs is OK: the failures are retried in the next round. The line
// still names the count. A failed share of failedWarnPercent or more of the answered and failed CVEs is a WARN.
const failedWarnPercent = 5

// perCVELine judges a per-CVE source (Red Hat, Ubuntu) from vendor_cve_cache: these sources write no
// vendor_feeds row. A source that answers empty (HTTP 404) for almost every CVE is a WARN: the base
// URL may be wrong, and every CVE would look clean without an error. A failed query alone is no WARN, see
// failedWarnPercent. Slow answers of single CVEs (store.SlowAnswerPrefix) do not count for the share or for
// "keeps failing": they are a WARN only without progress. It is a WARN when the source is not fresh, the
// failed share is high, a CVE keeps failing for more than two refresh times, or no query worked in the last refresh time while a try failed.
func perCVELine(name, rawURL string, cs store.VendorCVEStats, refresh time.Duration, now time.Time) feedLine {
	l := feedBase(name, cs.NewestOK, cs.NewestTry, refresh, now)
	lastErr := ""
	if cs.LastError != "" && cs.ErrorAt > cs.NewestOK { // an error older than the newest success was retried
		lastErr = cs.LastError
	}
	var why []string
	if broken := cs.Failed - cs.Slow; broken > 0 && broken*100 >= failedWarnPercent*(cs.OK+cs.Failed) {
		why = append(why, fmt.Sprintf("%d of %d queries failed", cs.Failed, cs.OK+cs.Failed))
	}
	if ok, err := time.Parse(time.RFC3339Nano, cs.FailedOldestOK); err == nil && now.Sub(ok) > 2*refresh {
		why = append(why, "some CVEs keep failing")
	}
	if lastErr != "" {
		if ok, err := time.Parse(time.RFC3339Nano, cs.NewestOK); err != nil || now.Sub(ok) > refresh {
			why = append(why, "no query worked in the last refresh time")
		}
	}
	if len(why) > 0 {
		l.warn = true
	}
	if cs.OK > 0 {
		l.text += fmt.Sprintf(", %d CVEs queried", cs.OK)
		if cs.NotFound > 0 {
			l.text += fmt.Sprintf(" (%d not found (404))", cs.NotFound)
		}
	}
	if cs.Failed > 0 {
		l.text += fmt.Sprintf(", %d failed", cs.Failed)
		if cs.LastError != "" {
			l.text += " (last error: " + oneLine(cs.LastError) + ")"
		}
		switch {
		case l.warn:
		case cs.Slow == cs.Failed:
			l.text += ", " + slowHint(urlHost(rawURL))
		default:
			l.text += ", retried next round"
		}
	}
	if cs.Pending > 0 {
		l.text += fmt.Sprintf(", %d still to ask", cs.Pending)
	}
	if len(why) > 0 {
		l.text += "; " + strings.Join(why, "; ")
	}
	hint := l.warn // the hint only goes with a feed problem, not with the 404 text below
	if cs.Known >= noDataMin && cs.NotFound*100 >= noDataPercent*cs.Known {
		l.warn = true
		l.text += fmt.Sprintf("; %d of %d CVEs gave HTTP 404: the base URL %s may be wrong", cs.NotFound, cs.Known, rawURL)
	}
	if hint {
		l.text += " [" + feedHint(rawURL, urlHost(rawURL), cs.LastError) + "]"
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

// vexFeedCheck reports the VEX repository download ([vex], source "repo"). It is a WARN when the
// repositories were never downloaded or the last download is older than twice the refresh time.
func vexFeedCheck(c config.VEX, trivyOn bool, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if !trivyOn || !c.Enabled || !slices.Contains(c.Sources, "repo") {
		return docCheck{Status: docOK, Fact: "VEX repositories: not configured ([vex] enabled with source repo)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "VEX repositories are on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	st := f.VEXFeed
	l := feedState("VEX", firstOr(c.RepoURLs), st.LastOK, st.LastTry, st.Error, c.Refresh.Duration, now)
	return feedsCheck("VEX repositories", []feedLine{l}, "Read the hint in brackets: network errors name egress or DNS, HTTP errors name the status and the URL. Then wait one refresh time. Until the first download works, maintainer VEX statements are not applied (docs/RUNBOOK.md, doctor).")
}

// coverageGitCheck reports the update coverage read from the Git repository
// ([update_coverage] git_inventories). It is a WARN when the inventory files were never read, the
// last read failed, or the last good read is older than twice the refresh time. Until a read works,
// every host is "unknown" in the update coverage column, never "covered".
func coverageGitCheck(c config.UpdateCoverage, repo config.PlaybookRepo, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if !c.Enabled || len(c.GitInventories) == 0 {
		return docCheck{Status: docOK, Fact: "update coverage from Git: not configured ([update_coverage] git_inventories)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "update coverage from Git is on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	st := f.CoverageGit
	l := feedState("Update coverage (Git)", repo.APIURL, st.LastOK, st.LastTry, st.Error, c.Refresh.Duration, now)
	return feedsCheck("update coverage from Git", []feedLine{l}, "Read the hint in brackets. The inventory files are read from the [playbook_repo] repository with its read token; a missing file, a wrong path or an inventory that cannot be parsed makes every host unknown (docs/PLAYBOOK-CHECK.md, update coverage).")
}

func firstOr(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// digestLostWeeks is how long a lost digest week stays a WARN in the doctor.
const digestLostWeeks = 2

// digestCheck reports the weekly digest ([notify.digest]). It is a WARN while a send keeps failing
// in the current week, and when the digest of a recent week was never sent.
func digestCheck(n config.Notify, f store.DoctorFacts, factsErr error, now time.Time) docCheck {
	if !n.Enabled || !n.Digest.Enabled {
		return docCheck{Status: docOK, Fact: "weekly digest: not configured ([notify.digest] is off)"}
	}
	if factsErr != nil {
		return docCheck{Status: docWarn, Fact: "weekly digest is on, state unknown: the database was not read", Next: "Fix the database check first."}
	}
	wk := digest.Week(now)
	var problems []string
	for _, ch := range []string{"email", "matrix"} {
		if t := f.DigestTries[ch]; t.Week == wk && t.Tries > 0 {
			problems = append(problems, fmt.Sprintf("%s: %d failed sends this week, last %s ago, still retrying", ch, t.Tries, age(now.Sub(t.Last))))
		}
		if lw := f.DigestLost[ch]; lw > 0 && wk-lw <= digestLostWeeks {
			problems = append(problems, fmt.Sprintf("%s: the digest of the week of %s was never sent", ch, digest.WeekStart(lw).Format("2006-01-02")))
		}
	}
	if len(problems) == 0 {
		return docCheck{Status: docOK, Fact: "weekly digest: no failed send"}
	}
	return docCheck{Status: docWarn, Fact: "weekly digest: " + strings.Join(problems, "; "),
		Next: "Check the mail server or the Matrix homeserver and the logs of the digest job. The job retries with a growing wait until the end of the week (docs/RUNBOOK.md, doctor)."}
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
