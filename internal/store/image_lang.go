package store

import (
	"slices"
	"strings"
)

// ImageLangFinding is one open CVE in a language package inside a container image
// (Trivy class lang-pkgs; ecosystem pypi, npm, maven, golang ...). It is an image finding
// like any other (it counts everywhere), but it never becomes an apt fix proposal: a new
// image fixes it.
type ImageLangFinding struct {
	Ecosystem, Pkg, Installed, VulnID, Severity, Fixed, Title, Path string
	Waiting                                                         string // as ImageDetailFinding.Waiting
}

// sortImageLang orders language findings worst severity first, then by ecosystem, package and CVE.
func sortImageLang(fs []ImageLangFinding) {
	slices.SortStableFunc(fs, func(a, b ImageLangFinding) int {
		if c := severityRankOf(a.Severity) - severityRankOf(b.Severity); c != 0 {
			return c
		}
		return strings.Compare(a.Ecosystem+"\x00"+a.Pkg+"\x00"+a.VulnID+"\x00"+a.Path+"\x00"+a.Installed, b.Ecosystem+"\x00"+b.Pkg+"\x00"+b.VulnID+"\x00"+b.Path+"\x00"+b.Installed)
	})
}
