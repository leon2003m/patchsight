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
	"regexp"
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

// appendLang adds the language packages as pkg:pypi / pkg:npm / pkg:composer / pkg:cargo / pkg:golang / pkg:maven components.
func appendLang(b *bom, lang []inventory.LangPackage) {
	for i, l := range lang {
		purl := langPURL(l)
		if purl == "" {
			continue
		}
		b.Components = append(b.Components, component{BOMRef: fmt.Sprintf("lang-%d", i), Type: "library",
			Name: l.Name, Version: l.Version, PURL: purl})
	}
}

// langPURL builds the purl of a language package per the purl spec: pypi names
// are lowercased with runs of -_. folded to '-'; the '@' of an npm scope is
// percent-encoded (pkg:npm/%40scope/name@1.0); composer is pkg:composer/vendor/name@1.0; cargo pkg:cargo/name@1.0; golang
// pkg:golang/github.com/org/mod@v1.0.0; maven pkg:maven/group/artifact@1.0.
// "" for an unknown ecosystem or a package without a usable version.
func langPURL(l inventory.LangPackage) string {
	if !l.Matchable() {
		return "" // a detected application without a version: nothing to match
	}
	switch l.Ecosystem {
	case inventory.EcoComposer:
		vendor, name, ok := strings.Cut(l.Name, "/")
		if !ok {
			return ""
		}
		return "pkg:composer/" + escape(vendor) + "/" + escape(name) + "@" + escape(l.Version)
	case inventory.EcoPyPI:
		return "pkg:pypi/" + escape(pypiName(l.Name)) + "@" + escape(l.Version)
	case inventory.EcoCargo:
		return "pkg:cargo/" + escape(l.Name) + "@" + escape(l.Version)
	case inventory.EcoGolang:
		// pkg:golang/<namespace>/<name>: the module path splits at its last "/"
		return "pkg:golang/" + escapePath(l.Name) + "@" + escape(l.Version)
	case inventory.EcoMaven:
		group, artifact, ok := strings.Cut(l.Name, ":")
		if !ok {
			return ""
		}
		return "pkg:maven/" + escape(group) + "/" + escape(artifact) + "@" + escape(l.Version)
	case inventory.EcoNPM:
		scope, name, ok := strings.Cut(l.Name, "/")
		if !ok {
			return "pkg:npm/" + escape(l.Name) + "@" + escape(l.Version)
		}
		return "pkg:npm/" + escape(scope) + "/" + escape(name) + "@" + escape(l.Version)
	}
	return ""
}

var rePyFold = regexp.MustCompile(`[-_.]+`)

// pypiName normalizes a Python distribution name (PEP 503).
func pypiName(n string) string { return rePyFold.ReplaceAllString(strings.ToLower(n), "-") }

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

// escapePath escapes every segment of a "/"-separated path and keeps the "/".
func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = escape(s)
	}
	return strings.Join(segs, "/")
}

// escape percent-encodes everything but the purl-safe characters. Package
// fields are already restricted by the inventory parsers; this keeps the purl
// well-formed regardless.
func escape(s string) string {
	var sb strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_', c == '~':
			sb.WriteByte(c)
		default:
			fmt.Fprintf(&sb, "%%%02X", c)
		}
	}
	return sb.String()
}
