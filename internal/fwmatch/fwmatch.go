// Package fwmatch turns a firmware component (vendor, model) into the hardware or firmware CPE that NVD uses for
// it (docs/FIRMWARE.md, "Matching to CVEs"). It guesses only where the vendor and the model normalise reliably:
// the system BIOS of a machine from a vendor in the table below. Every other component (BMC, NIC, disk, fwupd
// device) needs an admin to confirm the CPE. A guess is never certain, so the caller shows it with its confidence.
package fwmatch

import (
	"regexp"
	"strings"
)

// Confidence of a match.
const (
	Confirmed = "confirmed" // an admin confirmed or corrected the CPE
	Medium    = "medium"    // PatchSight guessed from a known vendor and the model name
)

// Origin of a match.
const (
	OriginAuto      = "auto"
	OriginConfirmed = "confirmed"
)

// Guess is a CPE 2.3 vendor and product, in the firmware (part o) form: cpe:2.3:o:<Vendor>:<Product>.
type Guess struct {
	Part, Vendor, Product string
	Confidence            string
}

// vendors maps the text that DMI reports as system manufacturer (lower case, without company suffix) to the
// NVD vendor name. Only vendors with a stable NVD naming are listed. An unknown vendor gives no guess.
var vendors = map[string]string{
	"dell":                         "dell",
	"dell inc":                     "dell",
	"hp":                           "hp",
	"hewlett-packard":              "hp",
	"hewlett packard":              "hp",
	"hpe":                          "hpe",
	"hewlett packard enterprise":   "hpe",
	"lenovo":                       "lenovo",
	"supermicro":                   "supermicro",
	"super micro computer":         "supermicro",
	"fujitsu":                      "fujitsu",
	"fujitsu technology solutions": "fujitsu",
	"cisco systems":                "cisco",
	"cisco":                        "cisco",
	"asus":                         "asus",
	"asustek computer":             "asus",
	"gigabyte technology":          "gigabyte",
	"intel":                        "intel",
	"intel corporation":            "intel",
}

var (
	suffixRe = regexp.MustCompile(`[ ,.]+(inc|corp|corporation|co|ltd|gmbh|llc|ag|se)\.?$`)
	modelBad = regexp.MustCompile(`[^a-z0-9._+-]+`)
	multiUnd = regexp.MustCompile(`_+`)
	generic  = map[string]bool{"": true, "system_product_name": true, "to_be_filled_by_o.e.m": true, "default_string": true, "not_specified": true, "unknown": true, "none": true, "system_name": true}
)

// NormVendor returns the NVD vendor name for a DMI manufacturer text, or "" if the vendor is not in the table.
func NormVendor(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for prev := ""; prev != s; {
		prev = s
		s = strings.TrimSpace(suffixRe.ReplaceAllString(s, ""))
	}
	return vendors[s]
}

// NormModel turns a model text into the NVD product style: lower case, words joined by an underscore.
// "PowerEdge R740" gives "poweredge_r740". It returns "" for placeholder text of a vendor that left the field empty.
func NormModel(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "_")
	s = modelBad.ReplaceAllString(s, "_")
	s = multiUnd.ReplaceAllString(s, "_")
	s = strings.Trim(s, "_.-")
	if generic[s] || len(s) > 60 {
		return ""
	}
	return s
}

// GuessBIOS guesses the firmware CPE of a system BIOS from the system manufacturer and the system model:
// cpe:2.3:o:<vendor>:<model>_firmware. NVD names the BIOS of a machine like this for most vendors, but not all,
// so the result has the confidence Medium and must be shown as a guess. ok is false if the vendor is unknown or
// the model is empty or a placeholder.
func GuessBIOS(sysVendor, model string) (Guess, bool) {
	v, m := NormVendor(sysVendor), NormModel(model)
	if v == "" || m == "" {
		return Guess{}, false
	}
	return Guess{Part: "o", Vendor: v, Product: m + "_firmware", Confidence: Medium}, true
}
