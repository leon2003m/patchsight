// Package images decides which container images PatchSight may scan and
// builds the reference it hands to Trivy. The image reference in the
// inventory comes from the (untrusted) host: nothing from it reaches Trivy
// except a registry host from the operator's allowlist and a repository path
// and digest that passed strict validation.
package images

import (
	"errors"
	"regexp"
	"strings"
)

// Reasons why a container is not scanned. They are fixed strings, so no
// untrusted text ends up in the UI through them.
const (
	ReasonOff      = "container scanning is not configured ([images] registries is empty)"
	ReasonNoDigest = "no registry digest: image not in a registry (built locally or never pulled), so it is not scanned"
	ReasonBadRef   = "image reference is not valid"
	ReasonMismatch = "digest does not match the image reference"
	ReasonForeign  = "registry is not in the [images] allowlist"
)

const (
	maxRefBytes  = 255
	maxRepoBytes = 255
	maxRepoParts = 10
	maxRegistry  = 255
)

var (
	// A registry is host or host:port, lower case, as in an image reference.
	reRegistry = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$`)
	// One repository path component (OCI distribution spec).
	reRepoPart = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	reTag      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	reDigest   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ValidRegistry reports whether s is an acceptable allowlist entry.
func ValidRegistry(s string) bool { return len(s) <= maxRegistry && reRegistry.MatchString(s) }

// ValidDigest reports whether s is a lower-case sha256 digest.
func ValidDigest(s string) bool { return reDigest.MatchString(s) }

// Policy is the registry allowlist plus the optional pull-through proxies. The
// zero value and nil scan nothing.
type Policy struct {
	allowed map[string]bool
	proxies map[string]string // upstream registry -> "proxyhost[/path]" (host is allowed)
}

// NewPolicyProxies is NewPolicy with pull-through proxies: upstream registry
// host -> proxy prefix "host[:port]/project[/...]". The prefix's registry host
// must itself be in registries. An image of a registry that is not allowed but
// has a proxy is scanned through it (see Classify).
func NewPolicyProxies(registries []string, proxies map[string]string) (*Policy, error) {
	p, err := NewPolicy(registries)
	if err != nil {
		return nil, err
	}
	for up, prefix := range proxies {
		if !ValidRegistry(up) {
			return nil, errors.New("images: invalid proxied registry " + quote(up) + " (want host or host:port, lower case)")
		}
		bad := errors.New("images: invalid proxy prefix " + quote(prefix) + " for " + quote(up) + " (want host[:port]/project)")
		host, path, _ := strings.Cut(prefix, "/")
		if !ValidRegistry(host) || path == "" || len(prefix) > maxRepoBytes {
			return nil, bad
		}
		for _, c := range strings.Split(path, "/") {
			if !reRepoPart.MatchString(c) {
				return nil, bad
			}
		}
		if !p.allowed[host] {
			return nil, errors.New("images: proxy host " + quote(host) + " for " + quote(up) + " is not in the registries allowlist")
		}
		if p.proxies == nil {
			p.proxies = map[string]string{}
		}
		p.proxies[up] = prefix
	}
	return p, nil
}

// ProxyPrefix returns the proxy prefix a scan reference was built through for
// the original image reference, "" if it is on the image's own registry (or
// either reference is not valid). Needs no policy: the scan reference is
// prefix + "/" + the image's repository + "@digest".
func ProxyPrefix(imageRef, scanRef string) string {
	reg, repo, _, ok := split(imageRef)
	if !ok || scanRef == "" || IsLocalScanRef(scanRef) {
		return ""
	}
	name, _, _ := strings.Cut(scanRef, "@")
	prefix, found := strings.CutSuffix(name, "/"+repo)
	if !found || prefix == reg || prefix == "" {
		return ""
	}
	return prefix
}

// NewPolicy validates the registries (host or host:port, lower case).
func NewPolicy(registries []string) (*Policy, error) {
	p := &Policy{allowed: map[string]bool{}}
	for _, r := range registries {
		if !ValidRegistry(r) {
			return nil, errors.New("images: invalid registry " + quote(r) + " (want host or host:port, lower case)")
		}
		p.allowed[r] = true
	}
	return p, nil
}

func quote(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.ToValidUTF8(s, "?")
}

// Enabled reports whether any registry is allowed.
func (p *Policy) Enabled() bool { return p != nil && len(p.allowed) > 0 }

// Classify returns the reference to scan, "registry/repo@sha256:hex", or ""
// and the reason why the container cannot be scanned. imageRef and digest are
// the untrusted inventory fields. The tag in imageRef is ignored: only the
// digest identifies what runs.
func (p *Policy) Classify(imageRef, digest string) (scanRef, reason string) {
	if !p.Enabled() {
		return "", ReasonOff
	}
	if digest == "" {
		return "", ReasonNoDigest
	}
	if !ValidDigest(digest) {
		return "", ReasonBadRef
	}
	reg, repo, refDigest, ok := split(imageRef)
	if !ok {
		return "", ReasonBadRef
	}
	if refDigest != "" && refDigest != digest {
		return "", ReasonMismatch
	}
	if !p.allowed[reg] {
		prefix, ok := p.proxies[reg]
		if !ok {
			return "", ReasonForeign
		}
		// Same repository path and the same digest, through the proxy.
		return prefix + "/" + repo + "@" + digest, ""
	}
	return reg + "/" + repo + "@" + digest, ""
}

// split parses [registry/]repo[:tag][@sha256:hex] strictly. Without an
// explicit registry the reference means Docker Hub ("docker.io", and a single
// component lives in "library/"). refDigest is "" if the reference has none.
func split(ref string) (registry, repo, refDigest string, ok bool) {
	if ref == "" || len(ref) > maxRefBytes {
		return "", "", "", false
	}
	name := ref
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name, refDigest = name[:i], name[i+1:]
		if !reDigest.MatchString(refDigest) {
			return "", "", "", false
		}
	}
	parts := strings.Split(name, "/")
	last := len(parts) - 1
	if i := strings.IndexByte(parts[last], ':'); i >= 0 { // tag
		if !reTag.MatchString(parts[last][i+1:]) {
			return "", "", "", false
		}
		parts[last] = parts[last][:i]
	}
	registry = "docker.io"
	switch {
	case len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost"):
		registry, parts = parts[0], parts[1:]
	case len(parts) == 1:
		parts = []string{"library", parts[0]}
	}
	if !ValidRegistry(registry) || len(parts) > maxRepoParts {
		return "", "", "", false
	}
	for _, c := range parts {
		if !reRepoPart.MatchString(c) {
			return "", "", "", false
		}
	}
	repo = strings.Join(parts, "/")
	if len(repo) > maxRepoBytes {
		return "", "", "", false
	}
	return registry, repo, refDigest, true
}

// ValidScanRef reports whether ref has exactly the form Classify returns:
// "registry/repo@sha256:hex", canonical, without a tag. Trivy is only ever
// given references that pass this.
func ValidScanRef(ref string) bool {
	reg, repo, d, ok := split(ref)
	return ok && d != "" && ref == reg+"/"+repo+"@"+d && strings.HasPrefix(ref, reg+"/")
}
