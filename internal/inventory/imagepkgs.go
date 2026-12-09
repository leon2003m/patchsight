package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"patchsight/internal/images"
)

// The patchsight.docker.image.pkgs item (docs/ZABBIX-KEYS.md "patchsight.docker.image.pkgs"):
// the OS packages of container images that were built on the host and have no registry digest.
// The host reads them with docker cp; PatchSight matches them like the packages of a host.
//
//	#pw-v1 docker-image-pkgs
//	@image <TAB> image_id <TAB> status <TAB> format <TAB> pretty_name
//	<package rows of the format>            (only with status "ok")
//	@skipped <TAB> n                        (optional)
//	@end
//
// Everything is host input: strict shapes, limits, and a list that has no "@end" line is rejected.

// Status values of an image block. Only ImgOK has package rows. Any other value means "not scanned".
const (
	ImgOK            = "ok"
	ImgCut           = "cut"
	ImgNoOSRelease   = "no-os-release"
	ImgNoPkgDB       = "no-pkg-db"
	ImgUnsupportedDB = "unsupported-db"
	ImgRpmNoTool     = "rpm-no-tool"
	ImgRpmUnreadable = "rpm-unreadable"
	ImgCopyFailed    = "copy-failed"
)

// Package database formats of a block (the "format" field).
const (
	ImgFormatDeb    = FormatDeb
	ImgFormatRPM    = FormatRPM
	ImgFormatPacman = "pacman"
	ImgFormatAPK    = "apk"
)

// Limits of the item.
const (
	// MaxLocalImages is the number of image blocks PatchSight reads from one host (the agent sends at most 10).
	MaxLocalImages = 50
	// MaxLocalImagePkgs is the number of package rows PatchSight reads for one image (the agent sends at most 4000).
	MaxLocalImagePkgs = 10000
)

// Errors that reject the whole item.
var (
	// ErrNoEnd: the list has no "@end" line, so it may be cut off.
	ErrNoEnd = errors.New("inventory: image package list has no @end line (cut off?)")
	// ErrBadBlock: a control line (@image, @skipped) has the wrong shape.
	ErrBadBlock = errors.New("inventory: image package list has a malformed block line")
)

var (
	reImageStatus = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
	reImageFormat = regexp.MustCompile(`^(deb|rpm|pacman|apk|-)$`)
	reImageID     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// LocalImage is one image block: the package list of an image built on the host.
type LocalImage struct {
	// ImageID is the local image ID (sha256:<64 hex>) the containers name in patchsight.docker.containers.
	ImageID string
	// Status is what the agent reports (Img*); Format the package database it read (ImgFormat*, "" = none).
	Status, Format string
	// OS is the operating system of the image, from os-release, mapped like the host OS (ID empty: not matchable).
	OS OS
	// Packages are the valid rows. Rejected counts the rows that failed validation: they are
	// installed packages that are never matched.
	Packages []Package
	Rejected int
}

// LocalImages is the parsed item.
type LocalImages struct {
	Images []LocalImage
	// Skipped is the number of images the agent did not read because of its image limit.
	Skipped int
	// Duplicate counts blocks whose image ID came twice (the later one is ignored).
	Duplicate int
}

// Find returns the block of an image ID.
func (l LocalImages) Find(id string) *LocalImage {
	for i := range l.Images {
		if l.Images[i].ImageID == id {
			return &l.Images[i]
		}
	}
	return nil
}

// ScanFormat is the package format PatchSight reads the rows with ("deb", "rpm", "pacman") for an OS, or "".
func ScanFormat(o OS) string {
	switch {
	case o.IsArch():
		return ImgFormatPacman
	case o.ID == OSAlpine:
		return ImgFormatAPK
	}
	return o.PackageFormat()
}

// SkipReason is why the image cannot be scanned from its package list; "" if it can. The
// sentences are fixed: no text of the host reaches a page through them (the OS name excepted,
// which passed the same character check as the host OS name).
func (l LocalImage) SkipReason() string {
	const p = "locally built image: "
	switch l.Status {
	case ImgOK:
	case ImgCut:
		return p + "the package list is longer than the agent limits and was cut off, so the image is not scanned"
	case ImgNoOSRelease:
		return p + "the operating system of the image cannot be read (no valid os-release file), so the image is not scanned"
	case ImgNoPkgDB:
		return p + "no package database was found in the image, so nothing was checked"
	case ImgUnsupportedDB:
		return p + "the package database of the image is not supported, so the image is not scanned"
	case ImgRpmNoTool:
		return p + "the image has an rpm database, but the host has no rpm tool to read it, so the image is not scanned"
	case ImgRpmUnreadable:
		return p + "the rpm database of the image cannot be read, so the image is not scanned"
	case ImgCopyFailed:
		return p + "the files of the image could not be read from the container, so the image is not scanned"
	default:
		return p + "the agent reported a status that PatchSight does not know, so the image is not scanned"
	}
	if l.OS.ID == "" {
		name := l.OS.Pretty
		if name == "" {
			name = "unknown"
		}
		return p + "the operating system of the image (" + name + ") is not supported for package matching, so the image is not scanned"
	}
	if f := ScanFormat(l.OS); f == "" || f != l.Format {
		return p + "the package database of the image does not fit its operating system, so the image is not scanned"
	}
	if len(l.Packages) == 0 {
		return p + "no package database was found in the image, so nothing was checked"
	}
	return ""
}

// IsLocalImage reports whether the container runs a locally built image that is scanned from its package list.
func (c Container) IsLocalImage() bool { return images.IsLocalScanRef(c.ScanRef) }

// MissingLocalImageReason is the reason of a locally built container that has no block in the item.
const MissingLocalImageReason = "locally built image: no package list was delivered for this image (the item patchsight.docker.image.pkgs is missing, outdated, cut off or over the agent image limit), so the image is not scanned"

// Digest is the key under which the scan of the image is stored (the place of the registry digest
// of a pulled image): the SHA-256 of the image ID, the OS and the sorted package rows. Equal
// content gives an equal key on every host, so the scan is shared and cached; a host that sends
// another package list for an image ID gets its own key and cannot change the result of another host.
func (l LocalImage) Digest() string {
	rows := l.PackageRows()
	slices.Sort(rows)
	h := sha256.New()
	h.Write([]byte("patchsight-local-image-v1\n" + l.ImageID + "\n" + l.Format + "\n" + l.OS.ID + "\t" + l.OS.Version + "\n" + strings.Join(rows, "\n")))
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// PackageRows are the packages as text rows (name, version, arch, source, source version; tab separated).
func (l LocalImage) PackageRows() []string {
	rows := make([]string, len(l.Packages))
	for i, p := range l.Packages {
		rows[i] = strings.Join([]string{p.Name, p.Version, p.Arch, p.SourceName, p.SourceVersion}, "\t")
	}
	return rows
}

// PackagesFromRows is the reverse of PackageRows (rows come from PatchSight's own store).
func PackagesFromRows(text string) []Package {
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	out := make([]Package, 0, len(lines))
	for _, ln := range lines {
		f := strings.Split(ln, "\t")
		if len(f) == 5 {
			out = append(out, Package{f[0], f[1], f[2], f[3], f[4]})
		}
	}
	return out
}

// ParseDockerImagePkgs parses the patchsight.docker.image.pkgs item.
func ParseDockerImagePkgs(wire string) (LocalImages, error) {
	var res LocalImages
	s, err := decode(wire)
	if err != nil {
		return res, err
	}
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	if lines[0] != "#pw-v1 docker-image-pkgs" {
		return res, ErrBadHeader
	}
	if len(lines) > MaxLines {
		return res, ErrTooManyRows
	}
	if lines[len(lines)-1] != "@end" {
		return res, ErrNoEnd
	}
	lines = lines[1 : len(lines)-1]
	var cur *LocalImage
	var rows []string
	var dup bool
	flush := func() {
		if cur == nil {
			return
		}
		finishLocalImage(cur, rows)
		if res.Find(cur.ImageID) != nil || dup {
			res.Duplicate++
		} else {
			res.Images = append(res.Images, *cur)
		}
		cur, rows, dup = nil, nil, false
	}
	for _, ln := range lines {
		switch {
		case strings.HasPrefix(ln, "@image\t"):
			flush()
			f := strings.Split(ln, "\t")
			if len(f) != 5 || !reImageID.MatchString(f[1]) || !reImageStatus.MatchString(f[2]) || !reImageFormat.MatchString(f[3]) {
				return LocalImages{}, ErrBadBlock
			}
			if len(res.Images) >= MaxLocalImages {
				return LocalImages{}, ErrTooManyRows
			}
			cur = &LocalImage{ImageID: f[1], Status: f[2], Format: strings.TrimPrefix(f[3], "-")}
			if f[4] != "" {
				if len(f[4]) > 128 || !rePretty.MatchString(f[4]) {
					cur.Status = ImgNoOSRelease // an unusable name is no os-release
				} else {
					cur.OS = ImageOSFromPretty(f[4])
				}
			}
			dup = res.Find(f[1]) != nil
		case strings.HasPrefix(ln, "@skipped\t"):
			flush()
			n, err := strconv.Atoi(strings.TrimPrefix(ln, "@skipped\t"))
			if err != nil || n < 0 || n > 1<<20 {
				return LocalImages{}, ErrBadBlock
			}
			res.Skipped += n
		case cur == nil:
			return LocalImages{}, ErrBadBlock // a row outside a block
		default:
			rows = append(rows, ln)
		}
	}
	flush()
	return res, nil
}

// finishLocalImage reads the package rows of a block with the parser of its package format (the
// same row checks as the host items) and turns an unusable block into a status.
func finishLocalImage(l *LocalImage, rows []string) {
	if l.Status != ImgOK {
		return // rows of a block that is not ok are ignored: nothing from it is used
	}
	if len(rows) > MaxLocalImagePkgs {
		l.Status = ImgCut
		return
	}
	text := strings.Join(rows, "\n")
	switch l.Format {
	case ImgFormatDeb:
		r, err := parse("#pw-v1 dpkg\n"+text, "dpkg", 5, dpkgRow)
		l.setRows(r, err)
	case ImgFormatRPM:
		r, err := parseRpmText("#pw-v1 rpm\n" + text)
		l.setRows(r, err)
	case ImgFormatAPK:
		r, err := parse("#pw-v1 apk\n"+text, "apk", 4, apkRow)
		l.setRows(r, err)
	case ImgFormatPacman:
		// the agent sends name, version, architecture; the origin is not known for an image
		withOrigin := make([]string, len(rows))
		for i, r := range rows {
			withOrigin[i] = r + "\t" + PacmanRepo
		}
		pl, err := parsePacmanText("#pw-v1 pacman\n" + strings.Join(withOrigin, "\n"))
		l.setRows(Result[Package]{Items: pl.Packages, Rejected: pl.Rejected}, err)
	default:
		l.Status = ImgNoPkgDB
	}
}

func (l *LocalImage) setRows(r Result[Package], err error) {
	if err != nil {
		l.Status = ImgNoPkgDB
		return
	}
	l.Packages, l.Rejected = r.Items, r.Rejected
	sort.SliceStable(l.Packages, func(i, j int) bool { return l.Packages[i].Name < l.Packages[j].Name })
}

// OSAlpine is the OS id of an Alpine Linux host or image (Trivy's own family name).
const OSAlpine = "alpine"

var reAlpine = regexp.MustCompile(`^Alpine Linux v([0-9]{1,2}\.[0-9]{1,2})$`)

// ImageOSFromPretty is OSFromPretty for the os-release of a container image. The host mapping knows
// Alpine Linux too (version major.minor, as Trivy matches it); "Alpine Linux edge" has no release and is not matched.
func ImageOSFromPretty(pretty string) OS { return OSFromPretty(pretty) }

// apkRow validates one row of an apk package list: name, version, architecture and the origin (the source
// package, empty = the package is its own origin). The origin is what the Alpine advisories name.
func apkRow(f []string) (Package, bool) {
	ok := match(reRpmName, f[0]) && match(reVersion, f[1]) && match(reRpmArch, f[2]) && (f[3] == "" || match(reRpmName, f[3]))
	origin, ver := f[3], f[1]
	if origin == "" {
		origin = f[0]
	}
	return Package{Name: f[0], Version: f[1], Arch: f[2], SourceName: origin, SourceVersion: ver}, ok
}

// String is a short description for logs (no host text beyond the validated fields).
func (l LocalImage) String() string {
	return fmt.Sprintf("%s status=%s format=%s os=%s %s packages=%d rejected=%d", l.ImageID[:19], l.Status, l.Format, l.OS.ID, l.OS.Version, len(l.Packages), l.Rejected)
}
