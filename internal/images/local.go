package images

import "strings"

// Older versions scanned locally built images (no registry digest) from a package list that the host reported.
// Their scan reference had the form
//
//	local-image/<repository>@sha256:<64 hex>
//
// PatchSight no longer builds such references, but a last known container list and stored scans can still have
// them. The prefix cannot be the registry of a real scan reference: Classify never builds a reference for a
// registry host without a dot, a port or the name localhost, and ValidScanRef refuses it, so Trivy never gets this
// string.

// LocalPrefix starts the scan reference of a locally built image.
const LocalPrefix = "local-image/"

// LocalSource is the stored scan source of such an image. The UI says "from package list
// (locally built)" instead of a registry digest.
const LocalSource = "package list (locally built)"

// IsLocalScanRef reports whether ref is the scan reference of such an image.
func IsLocalScanRef(ref string) bool { return strings.HasPrefix(ref, LocalPrefix) }
