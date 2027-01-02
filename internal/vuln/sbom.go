// Package vuln matches host OS packages against the Trivy vulnerability DB.
// PatchSight builds a CycloneDX SBOM from the Zabbix inventory and runs
// `trivy sbom` on it locally: there is no agent on the hosts, and the scan
// never touches the network (the DB is updated outside PatchSight).
package vuln

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"patchsight/internal/inventory"
)

// ErrUnsupportedOS is returned for hosts whose distribution Trivy cannot match
// through this path (only Debian and Ubuntu are supported).
var ErrUnsupportedOS = errors.New("vuln: unsupported OS")

// CycloneDX subset. Verified against Trivy 0.76.2 (see sbom_test.go and
// lab/scripts/trivy-integration.sh): Trivy needs
//   - an "operating-system" component whose name is the family and whose
//     version is the Debian major or Ubuntu YY.MM,
//   - one library component per package with a pkg:deb purl (epoch and arch
//     as qualifiers, version without epoch),
//   - the source package as aquasecurity:trivy:SrcName/SrcVersion/SrcEpoch
//     properties. Debian and Ubuntu advisories hang off the source package;
//     without these properties only ~30% of the CVEs are found.
type bom struct {
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Components  []component `json:"components"`
}

type component struct {
	BOMRef     string     `json:"bom-ref"`
	Type       string     `json:"type"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	PURL       string     `json:"purl,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BuildSBOM returns the CycloneDX JSON for one host. lang holds the host's
// Python and npm packages as pkg:pypi / pkg:npm components (Trivy matches them
// against the GitHub advisories in its DB); nil if unknown or none.
func BuildSBOM(os inventory.OS, pkgs []inventory.Package, lang []inventory.LangPackage) ([]byte, error) {
	if !os.Supported() {
		return nil, ErrUnsupportedOS
	}
	return buildSBOM(os, pkgs, lang)
}

const (
	// batchPackages is the most components of a normal batch. Trivy keeps every
	// finding with its full description in memory until it writes the report
	// (~50 KB per finding in RSS), so one SBOM of a big host would need
	// gigabytes. Batches bound trivy's own memory; the reports are merged.
	batchPackages = 400
)

// heavySource reports whether a package belongs to a source that matches
// thousands of CVEs per binary package: the kernel (linux, linux-signed-*,
// linux-latest...; an old kernel package alone is ~8000 findings, ~400 MB of
// trivy RSS). Such packages are scanned one per batch. Over-matching (linux-base)
// only costs one more trivy run.
func heavySource(p inventory.Package) bool {
	return p.SourceName == "linux" || strings.HasPrefix(p.SourceName, "linux-")
}

// BuildSBOMs is BuildSBOM split into batches that are scanned one after the
// other (every batch carries the OS component, so Trivy detects the release
// in each): every kernel package alone, the rest in groups of batchPackages
// components. Every package is in exactly one batch; a small host is one SBOM.
func BuildSBOMs(os inventory.OS, pkgs []inventory.Package, lang []inventory.LangPackage) ([][]byte, error) {
	if !os.Supported() {
		return nil, ErrUnsupportedOS
	}
	var light, heavy []inventory.Package
	for _, p := range pkgs {
		if heavySource(p) || (os.PackageFormat() == inventory.FormatRPM && rpmHeavySource(p)) {
			heavy = append(heavy, p)
		} else {
			light = append(light, p)
		}
	}
	var out [][]byte
	add := func(pk []inventory.Package, lg []inventory.LangPackage) error {
		b, err := buildSBOM(os, pk, lg)
		out = append(out, b)
		return err
	}
	// Language packages count like OS packages in the group size.
	for len(light) > 0 || len(lang) > 0 {
		nPk := min(len(light), batchPackages)
		nLg := min(len(lang), batchPackages-nPk)
		if err := add(light[:nPk], lang[:nLg]); err != nil {
			return nil, err
		}
		light, lang = light[nPk:], lang[nLg:]
	}
	for _, p := range heavy {
		if err := add([]inventory.Package{p}, nil); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		if err := add(nil, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func buildSBOM(os inventory.OS, pkgs []inventory.Package, lang []inventory.LangPackage) ([]byte, error) {
	if os.PackageFormat() == inventory.FormatRPM {
		return buildRPMSBOM(os, pkgs, lang)
	}
	if os.ID == inventory.OSAlpine {
		return buildAPKSBOM(os, pkgs)
	}
	b := bom{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Components: []component{{BOMRef: "os", Type: "operating-system", Name: os.ID, Version: os.Version}}}
	distro := os.ID + "-" + os.Version
	for i, p := range pkgs {
		epoch, ver := splitEpoch(p.Version)
		purl := fmt.Sprintf("pkg:deb/%s/%s@%s?arch=%s", os.ID, escape(p.Name), escape(ver), escape(p.Arch))
		if epoch != "" {
			purl += "&epoch=" + escape(epoch)
		}
		purl += "&distro=" + escape(distro)
		c := component{BOMRef: fmt.Sprintf("pkg-%d", i), Type: "library", Name: p.Name, Version: p.Version, PURL: purl,
			Properties: []property{{"aquasecurity:trivy:SrcName", p.SourceName}}}
		srcEpoch, srcVer := splitEpoch(p.SourceVersion)
		c.Properties = append(c.Properties, property{"aquasecurity:trivy:SrcVersion", srcVer})
		if srcEpoch != "" {
			c.Properties = append(c.Properties, property{"aquasecurity:trivy:SrcEpoch", srcEpoch})
		}
		b.Components = append(b.Components, c)
	}
	appendLang(&b, lang)
	return json.Marshal(b)
}

// appendLang adds the language packages as pkg:pypi / pkg:npm / pkg:composer / pkg:cargo / pkg:golang / pkg:maven / pkg:gem components.
func appendLang(b *bom, lang []inventory.LangPackage) {
	for i, l := range lang {
		purl := langPURL(l)
		if purl == "" {
			continue
		}
		// Trivy has no advisory source for Perl distributions: they are inventory only (shown as not covered).
		// The wrapper row of a gem (the program itself) names the same gem as its gemspec row: one component is enough.
		if l.Ecosystem == inventory.EcoCPAN || (l.Ecosystem == inventory.EcoGem && l.Main) {
			continue
		}
		b.Components = append(b.Components, component{BOMRef: fmt.Sprintf("lang-%d", i), Type: "library",
			Name: l.Name, Version: l.Version, PURL: purl})
	}
}

// langPURL builds the purl of a language package (see inventory.LangPackage.PURL).
func langPURL(l inventory.LangPackage) string { return l.PURL() }

// pypiName normalizes a Python distribution name (PEP 503).
func pypiName(n string) string { return inventory.PyPIName(n) }

// InputHash identifies the scan input (OS, package set and language package
// set, order independent). Paths and counts are not part of it: they do not
// change what Trivy finds.
func InputHash(os inventory.OS, pkgs []inventory.Package, lang []inventory.LangPackage) string {
	lines := make([]string, 0, len(pkgs)+len(lang))
	for _, p := range pkgs {
		lines = append(lines, strings.Join([]string{p.Name, p.Version, p.Arch, p.SourceName, p.SourceVersion}, "\t"))
	}
	for _, l := range lang {
		lines = append(lines, strings.Join([]string{"lang", l.Ecosystem, l.Name, l.Version}, "\t"))
	}
	sort.Strings(lines)
	h := sha256.New()
	h.Write([]byte(os.ID + "\t" + os.Version + "\n" + strings.Join(lines, "\n")))
	return hex.EncodeToString(h.Sum(nil))
}

func splitEpoch(v string) (epoch, rest string) {
	if e, r, ok := strings.Cut(v, ":"); ok {
		return e, r
	}
	return "", v
}

// escape percent-encodes everything but the purl-safe characters.
func escape(s string) string { return inventory.PURLEscape(s) }
