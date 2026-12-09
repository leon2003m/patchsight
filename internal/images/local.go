package images

import "strings"

// Locally built images (no registry digest) are scanned from the package list the host reports
// (inventory.LocalImage), not pulled. Their scan reference has the form
//
//	local-image/<repository>@sha256:<64 hex>
//
// where the hex is the content key of the package list (inventory.LocalImage.Digest). The prefix
// cannot be the registry of a real scan reference: Classify never builds a reference for a registry
// host without a dot, a port or the name localhost, and ValidScanRef refuses it, so Trivy
// never gets this string.

// LocalPrefix starts the scan reference of a locally built image.
const LocalPrefix = "local-image/"

// LocalSource is the scan source stored for such an image. The UI says "from package list
// (locally built)" instead of a registry digest.
const LocalSource = "package list (locally built)"

// LocalScanRef builds the scan reference of a locally built image from the image reference
// of the container (untrusted: only a repository path that passes the same check as for a registry
// image is used, else "unnamed") and the content key.
func LocalScanRef(imageRef, digest string) string {
	repo := "unnamed"
	if reg, r, _, ok := split(imageRef); ok {
		repo = r
		if reg == "docker.io" {
			repo = strings.TrimPrefix(r, "library/") // "myapp" is not "library/myapp" for an image nobody pulled
		}
	}
	return LocalPrefix + repo + "@" + digest
}

// IsLocalScanRef reports whether ref was built by LocalScanRef.
func IsLocalScanRef(ref string) bool { return strings.HasPrefix(ref, LocalPrefix) }
