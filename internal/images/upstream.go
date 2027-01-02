package images

import (
	"slices"
	"strings"
)

func canonicalRegistry(r string) string {
	if r == "index.docker.io" || r == "registry-1.docker.io" {
		return "docker.io"
	}
	return r
}

// hubLibrary returns "registry/repository", with a Docker Hub short name (nginx) as the official
// repository (library/nginx): a proxy cache can accept the short name without library/.
func hubLibrary(reg, repo string) string {
	if reg == "docker.io" && !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return reg + "/" + repo
}

// Origins returns the "registry/repository" names that the image reference can mean, with one spelling for Docker
// Hub. proxies is [images] proxies: upstream registry -> proxy-cache prefix. A reference below a proxy prefix
// means the repository of that upstream; any other reference means itself. More than one name means that proxy
// prefixes overlap, so the reference is ambiguous. nil means that the reference is not valid.
func Origins(imageRef string, proxies map[string]string) []string {
	reg, repo, _, ok := split(imageRef)
	if !ok {
		return nil
	}
	name := reg + "/" + repo
	var out []string
	for upstream, prefix := range proxies {
		if rest, found := strings.CutPrefix(name, prefix+"/"); found {
			out = append(out, hubLibrary(canonicalRegistry(upstream), rest))
		}
	}
	if out == nil {
		return []string{hubLibrary(canonicalRegistry(reg), repo)}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// FromUpstream reports whether the image reference certainly names an image that somebody else builds, so that
// the operator cannot rebuild it. That is certain only for a Docker Official Image (docker.io/library/...), named
// directly or through a proxy cache of Docker Hub. Every other repository can be one that the operator publishes,
// also on a public registry: a proxy mapping says where an image is read from, not who builds it.
func FromUpstream(imageRef string, proxies map[string]string) bool {
	o := Origins(imageRef, proxies)
	return len(o) == 1 && strings.HasPrefix(o[0], "docker.io/library/")
}
