package inventory

import (
	"fmt"
	"regexp"
	"strings"
)

// PURL builds the purl of a language package per the purl spec: pypi names
// are lowercased with runs of -_. folded to '-'; the '@' of an npm scope is
// percent-encoded (pkg:npm/%40scope/name@1.0); composer is pkg:composer/vendor/name@1.0; cargo pkg:cargo/name@1.0; golang
// pkg:golang/github.com/org/mod@v1.0.0; gem pkg:gem/name@1.0; cpan pkg:cpan/Dist-Name@1.0; maven pkg:maven/group/artifact@1.0.
// "" for an unknown ecosystem or a package without a usable version (a detected application without a version,
// or a Go program built from a bare revision: nothing to match).
func (p LangPackage) PURL() string {
	if !p.ReleaseVersion() {
		return ""
	}
	switch p.Ecosystem {
	case EcoComposer:
		vendor, name, ok := strings.Cut(p.Name, "/")
		if !ok {
			return ""
		}
		return "pkg:composer/" + PURLEscape(vendor) + "/" + PURLEscape(name) + "@" + PURLEscape(p.Version)
	case EcoPyPI:
		return "pkg:pypi/" + PURLEscape(PyPIName(p.Name)) + "@" + PURLEscape(p.Version)
	case EcoGem:
		return "pkg:gem/" + PURLEscape(p.Name) + "@" + PURLEscape(p.Version)
	case EcoCPAN:
		return "pkg:cpan/" + PURLEscape(p.Name) + "@" + PURLEscape(p.Version)
	case EcoCargo:
		return "pkg:cargo/" + PURLEscape(p.Name) + "@" + PURLEscape(p.Version)
	case EcoGolang:
		// pkg:golang/<namespace>/<name>: the module path splits at its last "/"
		return "pkg:golang/" + purlEscapePath(p.Name) + "@" + PURLEscape(p.Version)
	case EcoMaven:
		group, artifact, ok := strings.Cut(p.Name, ":")
		if !ok {
			return ""
		}
		return "pkg:maven/" + PURLEscape(group) + "/" + PURLEscape(artifact) + "@" + PURLEscape(p.Version)
	case EcoNPM:
		scope, name, ok := strings.Cut(p.Name, "/")
		if !ok {
			return "pkg:npm/" + PURLEscape(p.Name) + "@" + PURLEscape(p.Version)
		}
		return "pkg:npm/" + PURLEscape(scope) + "/" + PURLEscape(name) + "@" + PURLEscape(p.Version)
	}
	return ""
}

var rePyFold = regexp.MustCompile(`[-_.]+`)

// PyPIName normalizes a Python distribution name (PEP 503).
func PyPIName(n string) string { return rePyFold.ReplaceAllString(strings.ToLower(n), "-") }

// purlEscapePath escapes every segment of a "/"-separated path and keeps the "/".
func purlEscapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = PURLEscape(s)
	}
	return strings.Join(segs, "/")
}

// PURLEscape percent-encodes everything but the purl-safe characters. Package
// fields are already restricted by the inventory parsers; this keeps the purl
// well-formed regardless.
func PURLEscape(s string) string {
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
