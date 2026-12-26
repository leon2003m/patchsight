package inventory

import (
	"regexp"
	"strings"
)

// Helpers of the "main software" check: they turn the data of a host (a git describe text, a container image
// reference, a package version) into a version that ClassifyUpdate can compare, and name a repository
// SUGGESTION. A suggestion counts for nothing until an admin confirms it.

var (
	reImageTag    = regexp.MustCompile(`^v?[0-9]{1,9}(?:\.[0-9]{1,9}){1,6}(?:-([A-Za-z][A-Za-z0-9]*(?:[.-][A-Za-z0-9]+)*))?$`)
	reGitAhead    = regexp.MustCompile(`^(.+)-([0-9]+)-g[0-9a-f]{4,64}$`)
	reGitHubURL   = regexp.MustCompile(`^(?:https|ssh|git)://(?:www\.)?github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?$`)
	reEpoch       = regexp.MustCompile(`^[0-9]+:`)
	reImageDomain = regexp.MustCompile(`^[A-Za-z0-9.-]+(?::[0-9]+)?$`)
)

// imageVariants are the tag suffixes that name a build variant of the same release (1.2.3-alpine). Any other
// letter suffix (1.2.3-rc1, 1.2.3-beta2) is read as a pre-release by ParseVersion.
var imageVariants = map[string]bool{
	"alpine": true, "slim": true, "bookworm": true, "bullseye": true, "buster": true, "trixie": true,
	"noble": true, "jammy": true, "focal": true, "debian": true, "ubuntu": true, "fpm": true,
	"apache": true, "cli": true, "full": true, "minimal": true, "distroless": true, "stable": true,
	"release": true, "ls": true, "oss": true,
}

// ImageVersion returns the version of a container image reference (name:tag). Only a tag that is a version with
// at least a major and a minor part counts: "latest", "stable", a major-only tag such as "16", a branch name, a
// digest reference and a reference without a tag give ok=false. A build variant suffix ("-alpine",
// "-bookworm-slim", "-fpm") is dropped; any other suffix stays (a pre-release).
func ImageVersion(ref string) (string, bool) {
	if i := strings.Index(ref, "@"); i >= 0 {
		return "", false // pinned by digest: the tag, if any, is not what runs
	}
	slash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon <= slash {
		return "", false
	}
	return versionText(ref[colon+1:])
}

// LabelVersion returns the version of the image label org.opencontainers.image.version under the same rule as
// an image tag (ImageVersion): at least a major and a minor part, a build variant suffix dropped.
func LabelVersion(label string) (string, bool) {
	return versionText(CleanImageVersion(label))
}

func versionText(tag string) (string, bool) {
	m := reImageTag.FindStringSubmatch(tag)
	if m == nil {
		return "", false
	}
	v := strings.TrimPrefix(tag, "v")
	if m[1] != "" {
		first, _, _ := strings.Cut(m[1], "-")
		if imageVariants[strings.ToLower(strings.TrimRight(first, "0123456789."))] {
			v = v[:len(v)-len(m[1])-1] // a build variant ("-alpine3.19", "-bookworm-slim"): same release
		} // else: a pre-release such as rc1, kept as it is
	}
	return v, true
}

// ImageRepoGuess suggests a GitHub repository from an image reference: ghcr.io/<owner>/<repo>, or
// docker.io/<org>/<name> (also written <org>/<name>). A registry that has no owner/repo link to GitHub, and an
// official image without an organisation, give "". The result is a SUGGESTION only.
func ImageRepoGuess(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	parts := strings.Split(ref, "/")
	if len(parts) >= 2 && (strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":")) && reImageDomain.MatchString(parts[0]) {
		switch strings.ToLower(parts[0]) {
		case "ghcr.io":
			parts = parts[1:]
		case "docker.io", "index.docker.io", "registry-1.docker.io":
			parts = parts[1:]
		default:
			return ""
		}
	}
	if len(parts) < 2 {
		return ""
	}
	name := parts[1]
	if i := strings.Index(name, ":"); i >= 0 {
		name = name[:i]
	}
	repo := parts[0] + "/" + name
	if parts[0] == "library" || !ValidRepo(repo) {
		return ""
	}
	return repo
}

// GitHubRepoFromURL returns owner/name of a GitHub URL (https, ssh or git scheme, optional ".git"), else "".
func GitHubRepoFromURL(u string) string {
	m := reGitHubURL.FindStringSubmatch(u)
	if m == nil {
		return ""
	}
	r := m[1] + "/" + m[2]
	if !ValidRepo(r) {
		return ""
	}
	return r
}

// GitTagVersion returns the tag of a "git describe --tags" text. ahead is true when HEAD is commits after the
// tag ("v1.2.3-5-g1a2b3c4"): the checkout is not exactly that release.
func GitTagVersion(describe string) (tag string, ahead bool) {
	if m := reGitAhead.FindStringSubmatch(describe); m != nil {
		return m[1], true
	}
	return describe, false
}

// PackageVersion turns the version of a distribution package into the upstream version that ParseVersion can
// read: it drops the epoch ("1:") and the distribution revision (the part after the last "-"), and reads "~rc1"
// as the pre-release "-rc1". A version that stays unreadable is compared by nobody (KindNone).
func PackageVersion(v string) string {
	v = reEpoch.ReplaceAllString(strings.TrimSpace(v), "")
	if i := strings.LastIndex(v, "-"); i > 0 {
		v = v[:i]
	}
	v = strings.Replace(v, "~", "-", 1)
	if i := strings.Index(v, "+"); i > 0 {
		v = v[:i]
	}
	return v
}

var reRepoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)

// ValidRepo reports whether s is a GitHub owner/name (the same grammar as advisory.ValidRepo; the store cannot import advisory).
func ValidRepo(s string) bool {
	if !reRepoName.MatchString(s) {
		return false
	}
	_, name, _ := strings.Cut(s, "/")
	return name != "." && name != ".." && !strings.HasSuffix(name, ".git")
}

var reMainName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+ -]{0,59}$`)

// ValidMainName reports whether s is acceptable as the name of a manual main software entry.
func ValidMainName(s string) bool { return reMainName.MatchString(s) }
