package vendor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"patchsight/internal/exploit"
	"patchsight/internal/store"
)

const (
	// MaxUbuntuBytes bounds one Ubuntu CVE document.
	MaxUbuntuBytes = 8 << 20
	maxUbuntuPkgs  = 5000
	esmNote        = "fix only via Ubuntu Pro/ESM"
)

type ubuntuStatus struct {
	Release     string `json:"release_codename"`
	Status      string `json:"status"`
	Description string `json:"description"`
}

type ubuntuDoc struct {
	ID       string `json:"id"`
	Priority string `json:"priority"`
	Packages []struct {
		Name     string         `json:"name"`
		Statuses []ubuntuStatus `json:"statuses"`
	} `json:"packages"`
}

// ubuntuRelease splits a release_codename into the plain codename and whether
// it is an ESM stream ("esm-infra/jammy", "esm-apps/focal", "trusty/esm").
func ubuntuRelease(s string) (codename string, esm bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if !strings.Contains(s, "esm") {
		return s, false
	}
	for _, p := range strings.Split(s, "/") {
		if p != "" && !strings.Contains(p, "esm") {
			return p, true
		}
	}
	return "", true
}

func ubuntuVerdict(status, priority string) (verdict string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "ignored":
		return store.VerdictWontFix, true
	case "deferred":
		return store.VerdictDeferred, true
	case "needed", "pending":
		switch strings.ToLower(strings.TrimSpace(priority)) {
		case "negligible", "low":
			return store.VerdictMinor, true
		}
		return store.VerdictAffected, true
	case "not-affected":
		return store.VerdictNotAffected, true
	}
	// released, unknown states and "DNE" (the release has no such package: a host that has it got it from
	// another source, about which Ubuntu says nothing)
	return "", false
}

// ParseUbuntu reads one Ubuntu Security CVE document and returns the verdicts
// per (release, source package). "released" alone is a fix Trivy already knows
// and is skipped; but a fix that only exists in an ESM stream (an esm-* release
// entry released while the plain release is not, or a released entry whose
// description names ESM) is shown with the note "fix only via Ubuntu Pro/ESM".
func ParseUbuntu(r io.Reader, cve string) ([]store.VendorVerdict, error) {
	if !exploit.ValidCVE(cve) {
		return nil, errors.New("ubuntu: invalid CVE id")
	}
	var d ubuntuDoc
	dec := json.NewDecoder(r)
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("ubuntu: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("ubuntu: trailing data")
	}
	if !strings.EqualFold(d.ID, cve) { // also a JSON answer that is no CVE document: it must not replace good data
		return nil, errors.New("ubuntu: document is for another CVE")
	}
	if len(d.Packages) > maxUbuntuPkgs {
		return nil, errors.New("ubuntu: too many packages")
	}
	var out []store.VendorVerdict
	for _, p := range d.Packages {
		if !pkgRe.MatchString(p.Name) {
			continue
		}
		type rel struct {
			plain  *ubuntuStatus
			esmFix bool
		}
		rels := map[string]*rel{}
		for i := range p.Statuses {
			s := &p.Statuses[i]
			code, esm := ubuntuRelease(s.Release)
			if !releaseRe.MatchString(code) {
				continue
			}
			e := rels[code]
			if e == nil {
				e = &rel{}
				rels[code] = e
			}
			switch {
			case esm:
				if strings.EqualFold(strings.TrimSpace(s.Status), "released") {
					e.esmFix = true
				}
			case e.plain == nil:
				e.plain = s
			}
		}
		for code, e := range rels {
			if e.plain == nil {
				continue
			}
			st := strings.ToLower(strings.TrimSpace(e.plain.Status))
			note := CleanText(e.plain.Description, maxNoteRunes)
			esmOnly := e.esmFix
			if st == "released" {
				if !strings.Contains(strings.ToLower(e.plain.Description), "esm") {
					continue // a normal fix: Trivy shows it
				}
				esmOnly = true
				st = "needed"
			}
			verdict, ok := ubuntuVerdict(st, d.Priority)
			if !ok {
				continue
			}
			if esmOnly && verdict != store.VerdictNotAffected && verdict != store.VerdictWontFix {
				if note == "" {
					note = esmNote
				} else {
					note = CleanText(esmNote+": "+note, maxNoteRunes)
				}
			}
			raw := strings.TrimSpace(e.plain.Status)
			if pr := CleanText(d.Priority, 20); pr != "" {
				raw += ", priority " + pr
			}
			out = append(out, store.VendorVerdict{
				Source: store.VendorUbuntu, Release: code, Pkg: p.Name, CVE: cve, Verdict: verdict,
				RawState: CleanText(raw, maxRawRunes), Note: note,
				URL: "https://ubuntu.com/security/" + cve,
			})
		}
	}
	slices.SortFunc(out, func(a, b store.VendorVerdict) int {
		return strings.Compare(a.Release+"/"+a.Pkg, b.Release+"/"+b.Pkg)
	})
	return out, nil
}
