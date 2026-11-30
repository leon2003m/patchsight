// Package vendor turns what a distribution says about a CVE (will not fix, fix
// deferred, minor issue, ...) into one small normalized verdict per (source,
// release, package, CVE), stored in SQLite and shown next to findings. Two
// adapters: the Debian security tracker JSON and the Red Hat Security Data API
// (per CVE). Both are optional outbound feeds, off by default. Everything from a
// feed is untrusted: ids, package and release names are validated, notes are
// cleaned and length-capped, and the templates escape them. A verdict is display
// data only: it never hides, parks or re-counts a finding.
package vendor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"patchsight/internal/exploit"
	"patchsight/internal/store"
)

// Bounds.
const (
	MaxDebianBytes = 256 << 20 // compressed and decompressed size of the Debian download
	MaxRedHatBytes = 4 << 20   // one Red Hat CVE document
	MaxDebianRows  = 500_000   // verdicts kept from one Debian download
	maxNoteRunes   = 300
	maxRawRunes    = 100
)

var (
	pkgRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
	releaseRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	rhMajorRe = regexp.MustCompile(`^[0-9]{1,2}$`)
	rhCPERe   = regexp.MustCompile(`^cpe:/[oa]:redhat:enterprise_linux:([0-9]{1,2})(?:[.:]|$)`)
	rhNameRe  = regexp.MustCompile(`^Red Hat Enterprise Linux ([0-9]{1,2})(?:\b|$)`)
)

// ValidRelease reports whether s is usable as a Debian release name.
func ValidRelease(s string) bool { return releaseRe.MatchString(s) }

// CleanText makes untrusted feed text safe for storage: invalid UTF-8 and
// control characters become spaces, runs of white space collapse, and the
// result is cut to max runes.
func CleanText(s string, max int) string {
	s = strings.ToValidUTF8(s, " ")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || r == 0x202e || r == 0x200b || r == 0xfeff {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max])
		s = strings.TrimSpace(s) + "…"
	}
	return s
}

type debianRelease struct {
	Status       string `json:"status"`
	FixedVersion string `json:"fixed_version"`
	Urgency      string `json:"urgency"`
	NoDSA        string `json:"nodsa"`
	NoDSAReason  string `json:"nodsa_reason"`
}

type debianCVE struct {
	Releases map[string]debianRelease `json:"releases"`
}

// DebianResult is the outcome of ParseDebian.
type DebianResult struct {
	Rows    []store.VendorVerdict
	Skipped int // entries with unexpected value types (ignored, not fatal)
}

// debianVerdict maps one release entry; ok=false means nothing worth storing
// (resolved with a fix, undetermined, or plainly open without a note).
func debianVerdict(r debianRelease) (verdict, raw, note string, ok bool) {
	status := strings.ToLower(strings.TrimSpace(r.Status))
	urgency := strings.ToLower(strings.TrimSpace(r.Urgency))
	kind := strings.ToLower(r.NoDSA + " " + r.NoDSAReason)
	switch status {
	case "resolved":
		if strings.TrimSpace(r.FixedVersion) == "0" {
			return store.VerdictNotAffected, "resolved, not affected", "", true
		}
		return "", "", "", false
	case "open":
	default:
		return "", "", "", false
	}
	// the note is the human text of the no-dsa/ignored/postponed marker; a bare
	// marker word carries none
	for _, c := range []string{r.NoDSAReason, r.NoDSA} {
		c = CleanText(c, maxNoteRunes)
		switch strings.ToLower(c) {
		case "", "ignored", "postponed", "no-dsa", "end-of-life":
			continue
		}
		note = c
		break
	}
	switch {
	case strings.Contains(kind, "end-of-life") || urgency == "end-of-life":
		return store.VerdictWontFix, "open, end-of-life", note, true
	case strings.Contains(kind, "ignored"):
		return store.VerdictWontFix, "open, ignored", note, true
	case strings.Contains(kind, "postponed"):
		return store.VerdictDeferred, "open, postponed", note, true
	case strings.TrimSpace(r.NoDSA+r.NoDSAReason) != "":
		raw := "open, no-dsa"
		if strings.Contains(kind, "minor") {
			return store.VerdictMinor, raw, note, true
		}
		return store.VerdictDeferred, raw, note, true
	case urgency == "unimportant":
		return store.VerdictMinor, "open, urgency unimportant", note, true
	}
	return "", "", "", false
}

// ParseDebian streams the security-tracker JSON (package -> CVE -> releases)
// and returns the verdicts of the wanted releases. Only entries that say
// something are kept (see debianVerdict). A syntax error rejects the whole
// download; an entry with unexpected value types is skipped and counted.
func ParseDebian(r io.Reader, want map[string]bool) (DebianResult, error) {
	var res DebianResult
	dec := json.NewDecoder(r)
	expect := func(d json.Delim) error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if v, ok := t.(json.Delim); !ok || v != d {
			return fmt.Errorf("debian: unexpected JSON structure")
		}
		return nil
	}
	key := func() (string, error) {
		t, err := dec.Token()
		if err != nil {
			return "", err
		}
		s, ok := t.(string)
		if !ok {
			return "", errors.New("debian: unexpected JSON structure")
		}
		return s, nil
	}
	if err := expect('{'); err != nil {
		return res, fmt.Errorf("debian: %w", err)
	}
	seen := map[[3]string]bool{}
	packages := 0
	for dec.More() {
		pkg, err := key()
		if err != nil {
			return res, fmt.Errorf("debian: %w", err)
		}
		packages++
		pkgOK := pkgRe.MatchString(pkg)
		if err := expect('{'); err != nil {
			return res, fmt.Errorf("debian: %w", err)
		}
		for dec.More() {
			cve, err := key()
			if err != nil {
				return res, fmt.Errorf("debian: %w", err)
			}
			var v debianCVE
			if err := dec.Decode(&v); err != nil {
				var te *json.UnmarshalTypeError
				if errors.As(err, &te) {
					res.Skipped++
					continue
				}
				return res, fmt.Errorf("debian: %w", err)
			}
			if !pkgOK || !exploit.ValidCVE(cve) {
				continue // TEMP-… ids and anything hostile are not CVEs we can match
			}
			for rel, e := range v.Releases {
				if !want[rel] || !releaseRe.MatchString(rel) {
					continue
				}
				verdict, raw, note, ok := debianVerdict(e)
				if !ok {
					continue
				}
				k := [3]string{rel, pkg, cve}
				if seen[k] {
					continue
				}
				seen[k] = true
				if len(res.Rows) >= MaxDebianRows {
					return res, fmt.Errorf("debian: more than %d verdicts", MaxDebianRows)
				}
				res.Rows = append(res.Rows, store.VendorVerdict{
					Source: store.VendorDebian, Release: rel, Pkg: pkg, CVE: cve, Verdict: verdict,
					RawState: CleanText(raw, maxRawRunes), Note: note,
					URL: "https://security-tracker.debian.org/tracker/" + cve,
				})
			}
		}
		if err := expect('}'); err != nil {
			return res, fmt.Errorf("debian: %w", err)
		}
	}
	if err := expect('}'); err != nil {
		return res, fmt.Errorf("debian: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return res, errors.New("debian: trailing data")
	}
	if packages == 0 {
		return res, errors.New("debian: no packages in the feed")
	}
	return res, nil
}

type rhState struct {
	ProductName string `json:"product_name"`
	FixState    string `json:"fix_state"`
	PackageName string `json:"package_name"`
	CPE         string `json:"cpe"`
}

type rhDoc struct {
	Name           string    `json:"name"`
	ThreatSeverity string    `json:"threat_severity"`
	Statement      string    `json:"statement"`
	PackageState   []rhState `json:"package_state"`
}

// rhVerdict maps Red Hat's fix_state; ok=false = nothing worth storing.
func rhVerdict(fixState, severity string) (verdict string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(fixState)) {
	case "will not fix", "out of support scope":
		return store.VerdictWontFix, true
	case "fix deferred":
		return store.VerdictDeferred, true
	case "affected":
		if strings.EqualFold(strings.TrimSpace(severity), "low") {
			return store.VerdictMinor, true
		}
		return store.VerdictAffected, true
	case "not affected":
		return store.VerdictNotAffected, true
	}
	return "", false // new, under investigation, ...
}

// ParseRedHat reads one Red Hat Security Data CVE document and returns the
// verdicts for RHEL releases. cve is the id that was asked for; a document
// naming another CVE is rejected.
func ParseRedHat(r io.Reader, cve string) ([]store.VendorVerdict, error) {
	if !exploit.ValidCVE(cve) {
		return nil, errors.New("redhat: invalid CVE id")
	}
	var d rhDoc
	dec := json.NewDecoder(r)
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("redhat: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("redhat: trailing data")
	}
	if d.Name != "" && d.Name != cve {
		return nil, errors.New("redhat: document is for another CVE")
	}
	sev := CleanText(d.ThreatSeverity, 20)
	note := CleanText(d.Statement, maxNoteRunes)
	if note == "" && sev != "" {
		note = "Red Hat severity: " + sev
	}
	var out []store.VendorVerdict
	seen := map[[2]string]bool{}
	for _, ps := range d.PackageState {
		rel := ""
		if m := rhCPERe.FindStringSubmatch(strings.TrimSpace(ps.CPE)); m != nil {
			rel = m[1]
		} else if m := rhNameRe.FindStringSubmatch(strings.TrimSpace(ps.ProductName)); m != nil {
			rel = m[1]
		}
		if rel == "" || !rhMajorRe.MatchString(rel) {
			continue
		}
		verdict, ok := rhVerdict(ps.FixState, d.ThreatSeverity)
		if !ok {
			continue
		}
		pkg := ps.PackageName
		if i := strings.LastIndex(pkg, "/"); i >= 0 { // module:stream/package
			pkg = pkg[i+1:]
		}
		if !pkgRe.MatchString(pkg) {
			continue
		}
		k := [2]string{rel, pkg}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, store.VendorVerdict{
			Source: store.VendorRedHat, Release: rel, Pkg: pkg, CVE: cve, Verdict: verdict,
			RawState: CleanText(ps.FixState, maxRawRunes), Note: note,
			URL: "https://access.redhat.com/security/cve/" + strings.ToLower(cve),
		})
	}
	return out, nil
}
