// Package archsec finds the known vulnerabilities of Arch Linux hosts. Trivy has no data for Arch
// Linux, so PatchSight downloads the advisory groups of the Arch Linux Security Tracker, matches
// them against the package versions of each host (with the pacman version rules, package
// pacver) and writes the result into the normal findings store.
//
// Everything downloaded is untrusted data: the parser is strict, the download is size capped, and
// a download that fails any check keeps the last good data.
package archsec

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"patchsight/internal/store"
)

// Bounds of the feed. The real feed has about 2,500 groups and 900 KB (December 2026).
const (
	MaxBytes            = 64 << 20
	MaxGroups           = 100_000
	MaxPackagesPerGroup = 200
	MaxIssuesPerGroup   = 5_000
)

var (
	reAVG     = regexp.MustCompile(`^AVG-[0-9]{1,9}$`)
	reCVE     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	rePkg     = regexp.MustCompile(`^[A-Za-z0-9@._+][A-Za-z0-9@._+-]{0,199}$`)
	reVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~_-]{1,200}$`)
	reWord    = regexp.MustCompile(`^[A-Za-z][A-Za-z -]{0,63}$`)
)

type group struct {
	Name     string   `json:"name"`
	Packages []string `json:"packages"`
	Status   string   `json:"status"`
	Severity string   `json:"severity"`
	Type     string   `json:"type"`
	Affected *string  `json:"affected"`
	Fixed    *string  `json:"fixed"`
	Issues   []string `json:"issues"`
}

// ParseTracker reads the JSON of https://security.archlinux.org/issues/all.json: an array of
// groups, each with "name" (AVG-n), "packages", "status", "severity", "type", "affected",
// "fixed" (null = no fix released), "issues" (CVE ids). Strict: a bad id, name or version
// rejects the whole feed (the old data stays). It returns one entry per package and group.
//
// A status or severity word that PatchSight does not know is kept as it is (the matcher treats
// every status except "Not affected" as a possible finding), only its form is checked.
func ParseTracker(r io.Reader) ([]store.ArchEntry, error) {
	dec := json.NewDecoder(r)
	var gs []group
	if err := dec.Decode(&gs); err != nil {
		return nil, fmt.Errorf("arch tracker: %w", err)
	}
	if dec.More() {
		return nil, errors.New("arch tracker: data after the JSON array")
	}
	if n := len(gs); n == 0 || n > MaxGroups {
		return nil, fmt.Errorf("arch tracker: %d groups (want 1..%d)", n, MaxGroups)
	}
	var out []store.ArchEntry
	seen := map[string]bool{}
	for i, g := range gs {
		if !reAVG.MatchString(g.Name) {
			return nil, fmt.Errorf("arch tracker: group %d has an invalid name", i+1)
		}
		if seen[g.Name] {
			return nil, fmt.Errorf("arch tracker: %s is listed twice", g.Name)
		}
		seen[g.Name] = true
		if n := len(g.Packages); n == 0 || n > MaxPackagesPerGroup {
			return nil, fmt.Errorf("arch tracker: %s has %d packages (want 1..%d)", g.Name, n, MaxPackagesPerGroup)
		}
		if len(g.Issues) > MaxIssuesPerGroup {
			return nil, fmt.Errorf("arch tracker: %s has too many issues", g.Name)
		}
		for _, c := range g.Issues {
			if !reCVE.MatchString(c) {
				return nil, fmt.Errorf("arch tracker: %s has an invalid CVE id", g.Name)
			}
		}
		if !reWord.MatchString(g.Status) || !reWord.MatchString(g.Severity) {
			return nil, fmt.Errorf("arch tracker: %s has an invalid status or severity", g.Name)
		}
		if g.Type != "" && !reWord.MatchString(g.Type) {
			return nil, fmt.Errorf("arch tracker: %s has an invalid type", g.Name)
		}
		affected, fixed := deref(g.Affected), deref(g.Fixed)
		for _, v := range []string{affected, fixed} {
			if v != "" && !reVersion.MatchString(v) {
				return nil, fmt.Errorf("arch tracker: %s has an invalid version", g.Name)
			}
		}
		for _, p := range g.Packages {
			if !rePkg.MatchString(p) {
				return nil, fmt.Errorf("arch tracker: %s has an invalid package name", g.Name)
			}
			out = append(out, store.ArchEntry{
				AVG: g.Name, Pkg: p, Status: g.Status, Severity: strings.ToUpper(g.Severity), Kind: g.Type,
				Affected: affected, Fixed: fixed, Issues: g.Issues,
			})
		}
	}
	return out, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
