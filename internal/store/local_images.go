package store

// Older versions scanned images that were built on a host from a package list that the host reported. PatchSight no
// longer reads such lists, but stored scans of such images can still carry these limit codes until they are pruned.

// LimitLocalOSOnly is the stored limit of an image that was scanned from the package list of the host: the packages
// of the OS were matched, but nothing else in the image was (language packages, binaries that were copied into the
// image, other files). The image therefore never counts as fully covered, and its findings are shown.
const LimitLocalOSOnly = "local-os-packages-only"

// LimitRegistryFailedPrefix starts the stored limit of an image that was scanned from the package list because the
// scan from the registry failed for a reason other than "not found" (login, network, ...). A short cleaned text of
// the registry error follows.
const LimitRegistryFailedPrefix = "registry-scan-failed:"
