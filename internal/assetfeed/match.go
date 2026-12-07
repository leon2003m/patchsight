// Package assetfeed keeps the advisory data of the external assets (CISA KEV
// names and NVD CVE API 2.0, fetched from configurable URLs) and decides, for
// every asset and CVE, one of the states affected, assess or info.
//
// The rule behind every decision: when something cannot be decided, the state
// is assess, never "not affected". An asset is never shown as clean.
package assetfeed

import (
	"encoding/json"
	"slices"
	"strings"

	"patchsight/internal/advisory"
	"patchsight/internal/store"
)

// Range is one vulnerable version range of a product, from an NVD cpeMatch.
// Exact is set when the criteria names one version; Update is the CPE update
// field of that criteria. Bad marks criteria that could not be read at all.
type Range struct {
	Exact     string `json:"exact,omitempty"`
	Update    string `json:"update,omitempty"`
	StartIncl string `json:"si,omitempty"`
	StartExcl string `json:"se,omitempty"`
	EndIncl   string `json:"ei,omitempty"`
	EndExcl   string `json:"ee,omitempty"`
	Bad       bool   `json:"bad,omitempty"`
	// Via names the firmware or software node ("o:vendor:product") of an NVD
	// configuration that a hardware asset matched through. HW lists the
	// hardware products ("vendor:product", comma separated) of the same configuration; a
	// firmware asset that names its hardware can drop the range when its
	// model is not in the list.
	Via string `json:"via,omitempty"`
	HW  string `json:"hw,omitempty"`
}

// Candidate is one CVE that may concern an asset.
type Candidate struct {
	VulnID string
	Source string // "nvd" or "kev"
	KEV    bool   // the CVE is in the KEV catalogue
	CVSS   float64
	// Ranges are the vulnerable ranges for the asset's product. Empty means
	// the source gives no range data.
	Ranges []Range
	// Fuzzy: the product was matched by similar name only (KEV), not exactly.
	Fuzzy bool
	// Hardware is the asset's own hardware model ("vendor:product", "" =
	// not named). A range whose configuration lists other hardware only is
	// skipped.
	Hardware string
}

// Result is the decision for one candidate.
type Result struct {
	State    string // store.AssetAffected, AssetAssess or AssetInfo
	Severity string // CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN
	Reason   string
}

// Severity names the CVSS base score band; a missing score (< 0) is UNKNOWN.
func Severity(cvss float64) string {
	switch {
	case cvss >= 9:
		return "CRITICAL"
	case cvss >= 7:
		return "HIGH"
	case cvss >= 4:
		return "MEDIUM"
	case cvss > 0:
		return "LOW"
	case cvss == 0:
		return "NONE"
	}
	return "UNKNOWN"
}

// Decide returns the state of a candidate for an asset with the given version
// ("" = unknown). listed is false only when the version is known, every range
// could be compared, and the version lies in none of them: then the CVE is not
// listed at all (that is not a clean bill of health, only "this CVE does not
// apply").
func Decide(version string, c Candidate) (res Result, listed bool) {
	sev := Severity(c.CVSS)
	if c.KEV && c.CVSS < 0 {
		sev = "UNKNOWN"
	}
	r := func(state, reason string) (Result, bool) {
		return Result{State: state, Severity: sev, Reason: reason}, true
	}

	if c.Fuzzy {
		return r(store.AssetAssess, "the KEV product name is similar to the asset's product, not equal: check by hand")
	}
	if version == "" {
		switch {
		case c.KEV:
			return r(store.AssetAssess, "version unknown and the CVE is in the KEV catalogue")
		case c.CVSS >= 9:
			return r(store.AssetAssess, "version unknown and the CVE is critical")
		case c.CVSS < 0:
			return r(store.AssetAssess, "version unknown and the CVE has no score yet")
		}
		return r(store.AssetInfo, "version unknown; "+strings.ToLower(sev)+" severity, not in KEV")
	}
	v, err := advisory.ParseInstalledVersion(version)
	if err != nil {
		return r(store.AssetAssess, "the asset version cannot be compared")
	}
	if len(c.Ranges) == 0 {
		if c.KEV {
			return r(store.AssetAffected, "version known and the CVE is in the KEV catalogue (no version range data)")
		}
		return r(store.AssetAssess, "no version range data for this CVE")
	}
	undecided := false
	for _, rg := range c.Ranges {
		if rg.otherHardware(c.Hardware) {
			continue // this configuration is for another hardware model
		}
		in, err := rg.contains(v)
		switch {
		case err != nil:
			undecided = true
		case in:
			if rg.Via != "" {
				return r(store.AssetAffected, "firmware version "+version+" is in a vulnerable range of "+rg.Via+" (NVD: that firmware running on this hardware)")
			}
			return r(store.AssetAffected, "version "+version+" is in a vulnerable range")
		}
	}
	if undecided {
		return r(store.AssetAssess, "a version range cannot be compared")
	}
	return Result{State: "", Severity: sev}, false
}

// otherHardware reports whether the range comes from a configuration that
// names hardware models and the asset's model (hw, "" = unknown) is none of
// them. Without data on either side it is false: the range stays.
func (rg Range) otherHardware(hw string) bool {
	return hw != "" && rg.HW != "" && !slices.Contains(strings.Split(rg.HW, ","), hw)
}

// contains reports whether v lies in the range. An error means "cannot tell".
func (rg Range) contains(v advisory.Version) (bool, error) {
	if rg.Bad {
		return false, advisory.ErrVersion
	}
	if rg.Exact != "" {
		if rg.Exact == "-" {
			return false, advisory.ErrVersion
		}
		e, err := advisory.ParseVersion(rg.Exact)
		if err != nil {
			return false, err
		}
		if v.Compare(e) != 0 {
			return false, nil
		}
		if rg.Update != "" && rg.Update != "*" && rg.Update != "-" {
			return false, advisory.ErrVersion // an update or patch level we cannot order
		}
		return true, nil
	}
	in := true
	for _, b := range []struct {
		text string
		ok   func(c int) bool
	}{
		{rg.StartIncl, func(c int) bool { return c >= 0 }},
		{rg.StartExcl, func(c int) bool { return c > 0 }},
		{rg.EndIncl, func(c int) bool { return c <= 0 }},
		{rg.EndExcl, func(c int) bool { return c < 0 }},
	} {
		if b.text == "" {
			continue
		}
		bv, err := advisory.ParseVersion(b.text)
		if err != nil {
			return false, err
		}
		if !b.ok(v.Compare(bv)) {
			in = false
		}
	}
	return in, nil
}

// ParseRanges reads the stored JSON list of ranges.
func ParseRanges(s string) ([]Range, error) {
	var rs []Range
	if s == "" {
		return nil, nil
	}
	err := json.Unmarshal([]byte(s), &rs)
	return rs, err
}

// KEVMatch compares a KEV vendor and product with the asset's names. exact:
// both equal after normalisation. fuzzy: not exact, but each side is equal or
// similar to the asset's (one contains the other, at least 3 letters).
func KEVMatch(a store.AssetRow, vendor, product string) (exact, fuzzy bool) {
	av, ap := a.CPEVendor, a.CPEProduct
	if a.KEVVendor != "" {
		av = a.KEVVendor
	}
	if a.KEVProduct != "" {
		ap = a.KEVProduct
	}
	kv, kp := norm(vendor), norm(product)
	av, ap = norm(av), norm(ap)
	if kv == "" || kp == "" || av == "" || ap == "" {
		return false, false
	}
	ve, pe := kv == av, kp == ap
	if ve && pe {
		return true, false
	}
	return false, (ve || similar(kv, av)) && (pe || similar(kp, ap))
}

// norm lower-cases and keeps letters and digits only.
func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func similar(a, b string) bool {
	if len(a) < 3 || len(b) < 3 {
		return false
	}
	return strings.Contains(a, b) || strings.Contains(b, a)
}
