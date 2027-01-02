package images

import (
	"slices"
	"strings"
	"testing"
)

func TestFromUpstream(t *testing.T) {
	proxies := map[string]string{
		"docker.io":            "harbor.example/dockerhub",
		"ghcr.io":              "harbor.example/ghcr",
		"git.internal.example": "harbor.example/forgejo", // a proxy of the operator's own registry
	}
	for ref, want := range map[string]bool{
		"traefik:v3.7":         true,
		"library/traefik:v3.7": true,
		"docker.io/library/traefik@sha256:" + hex64("a"): true,
		"index.docker.io/library/nginx:1.27":             true,
		"harbor.example/dockerhub/library/nginx:1.27":    true,
		"harbor.example/dockerhub/nginx:1.27":            true, // a proxy that accepts the short name
		// a proxy cache of a public registry does not prove who publishes the repository
		"grafana/grafana:11.0.0":                     false,
		"ghcr.io/org/app:1.0":                        false,
		"harbor.example/dockerhub/grafana/grafana:1": false,
		"harbor.example/ghcr/org/app:1":              false,
		"harbor.example/forgejo/apps/shop:1.0":       false,
		"git.internal.example/apps/shop:1.0":         false,
		"harbor.example/apps/shop:1.0":               false,
		"harbor.example/library/nginx:1.27":          false,
		"quay.io/org/app:1.0":                        false,
		"localhost/app:1":                            false,
		"":                                           false,
		"Not A Ref":                                  false,
	} {
		if got := FromUpstream(ref, proxies); got != want {
			t.Errorf("%q: %v, want %v", ref, got, want)
		}
	}
}

// Overlapping proxy prefixes: the reference is ambiguous, in every iteration order of the map.
func TestOriginsOverlappingPrefixes(t *testing.T) {
	proxies := map[string]string{
		"docker.io":            "harbor.example/cache",
		"git.internal.example": "harbor.example/cache/library",
	}
	const ref = "harbor.example/cache/library/shop:1.0"
	want := []string{"docker.io/library/shop", "git.internal.example/shop"}
	for range 50 {
		if got := Origins(ref, proxies); !slices.Equal(got, want) {
			t.Fatalf("Origins = %v, want %v", got, want)
		}
		if FromUpstream(ref, proxies) {
			t.Fatal("an ambiguous reference counts as upstream")
		}
	}
}

// A Docker Hub short name read through a proxy means the official repository, the same as with library/.
func TestOriginsHubShortName(t *testing.T) {
	proxies := map[string]string{"docker.io": "art.example/docker-remote"}
	want := []string{"docker.io/library/nginx"}
	for _, ref := range []string{"art.example/docker-remote/nginx:1.27", "art.example/docker-remote/library/nginx:1.25", "nginx:1.26"} {
		if got := Origins(ref, proxies); !slices.Equal(got, want) {
			t.Errorf("Origins(%q) = %v, want %v", ref, got, want)
		}
	}
}

func hex64(c string) string { return strings.Repeat(c, 64) }
