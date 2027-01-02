// Package inventory parses the Zabbix item formats defined in
// docs/ZABBIX-KEYS.md. All input is untrusted: parsers are strict, enforce
// limits, drop (and count) malformed lines and never execute anything.
package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"patchsight/internal/images"
)

// Limits from the data contract.
const (
	MaxValueBytes = 4 << 20
	MaxLines      = 20000
	MaxFieldBytes = 256

	// TruncatedAtBytes: Zabbix keeps at most 65535 bytes of a text item and
	// cuts longer values silently. A value of this size or more is treated as
	// probably cut and is not accepted. The 5 bytes of margin cover a cut on a
	// UTF-8 boundary; a value just under the limit may be a false alarm. The
	// limit applies to the value as Zabbix stored it (the wire value); a
	// compressed value may decode to more (see decode).
	TruncatedAtBytes = 65530
)

var (
	reName    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
	reVersion = regexp.MustCompile(`^[A-Za-z0-9.+:~_-]+$`)
	reArch    = regexp.MustCompile(`^[a-z0-9-]+$`)
	reSuite   = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)
	reCName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	reImage   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)
	reDigest  = regexp.MustCompile(`^(sha256:[a-f0-9]{64})?$`)
	reProject = regexp.MustCompile(`^[A-Za-z0-9_.-]*$`)
	reState   = regexp.MustCompile(`^[a-z]+$`)
	reOrigin  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	// reRepo: "host[:port]/path suite" of an apt repository (no user info, no query).
	reRepo = regexp.MustCompile(`^[A-Za-z0-9._+/:~ -]{1,200}$`)
	// rePath: an absolute path; the unmanaged-procs item may end with " (deleted)" (the file of a running program is gone).
	rePath = regexp.MustCompile(`^/[A-Za-z0-9._+/@-]{0,254}( \(deleted\))?$`)
)

// Errors that reject a whole item value.
var (
	ErrTooLarge    = errors.New("inventory: value too large")
	ErrTruncated   = errors.New("inventory: value probably cut off by the Zabbix text limit")
	ErrTooManyRows = errors.New("inventory: too many lines")
	ErrBadHeader   = errors.New("inventory: missing or wrong header")
	// ErrBadEncoding: a "#pw-gz1" value that is not valid base64 or gzip, is
	// incomplete or corrupt, has data after the stream, is empty or nested.
	// The collector treats it like a cut value: the item is not covered.
	ErrBadEncoding = errors.New("inventory: compressed value is damaged")
)

// Result is the outcome of parsing one item: the valid rows and the number of
// lines that were rejected.
type Result[T any] struct {
	Items    []T
	Rejected int
	// Truncated: the agent cut the list at its cap (a "@truncated" line, the
	// unmanaged-files and unmanaged-procs items).
	Truncated bool
	// CutReason and CutListed say why (CutCap, CutTime or CutUnreadable) and how many paths the agent listed
	// ("@truncated <reason> <n>"). An old agent prints a bare "@truncated": CutReason is then CutCap, CutListed 0.
	CutReason string
	CutListed int
	// Unreadable: paths the agent could not read (no permission, "@unreadable <path>"
	// lines of the unmanaged-files item). They are not scanned and never count as clean.
	Unreadable []string
	// Classes: what the agent says a listed path is ("@class <class> <path>" lines of the unmanaged-files item): one of
	// the Path* classes. A class is no finding; PatchSight shows it and does not count the path as unknown.
	Classes map[string]string
	// RootHelper: the state of the optional root helper ("@root-helper" line of the unmanaged-files item):
	// "ok <age seconds>", "stale <age seconds>", "missing" or "failed <reason>". "" = no line (switched off).
	RootHelper string
	// Absent: the host has no such package manager ("@absent" is the only line
	// after the header). It is no error and no data: the other item of the pair
	// (dpkg or rpm) is the one that counts.
	Absent bool
}

// Package is one installed package (dpkg, rpm or pacman).
type Package struct {
	Name, Version, Arch, SourceName, SourceVersion string
}

// Upgradable is one package with a pending upgrade.
type Upgradable struct {
	Name, Current, Candidate, OriginSuite string
}

// Container is one running container.
type Container struct {
	Name, ImageRef, ImageDigest, ComposeProject, State string
	// ComposeWorkingDir and ComposeConfigFiles are the Docker labels
	// com.docker.compose.project.working_dir and .config_files (empty = the
	// container has none, or an agent that does not send them). Untrusted host
	// input: ParseDocker keeps only a value that passes CleanComposePath /
	// CleanComposeFiles, else leaves it empty.
	ComposeWorkingDir, ComposeConfigFiles string
	// ImageID is the local image ID (sha256:<64 hex>, "" = an agent that does not send it). The parser checks
	// its shape; PatchSight does not use it further.
	ImageID string
	// ImageSource is the OCI label org.opencontainers.image.source of the image ("" = no label, or an agent that does not send it). The
	// parser keeps only a plain https URL of at most 200 bytes. It is a hint for a repository SUGGESTION, never a fact.
	ImageSource string
	// ImageVersion is the OCI label org.opencontainers.image.version of the image ("" = no label, or an agent that
	// does not send it). The parser keeps only a text that passes CleanImageVersion. It can be inherited from a
	// base image; it counts only when the tag of ImageRef is no version.
	ImageVersion string
	// RegistryDigest and RegistryRef are the digest and scan reference of the registry scan of a container that
	// an older version scanned from the package list of the host. Current versions never set them; a last known
	// container list (StaleSince) can still carry stored values.
	RegistryDigest, RegistryRef string
	// Filled by the collector (images.Policy), not by the parser: the
	// reference PatchSight may hand to Trivy, or why there is none.
	ScanRef, SkipReason string
	// StaleSince is set by the store, never by the parser: the container is from the last list the host reported, and the host has not
	// reported a list since this time (RFC 3339). "" = the list is current.
	StaleSince string
}

// ParseDpkg parses the patchsight.dpkg item.
func ParseDpkg(s string) (Result[Package], error) {
	return parseWire(s, "dpkg", 5, dpkgRow)
}

// dpkgRow validates one row of the dpkg package list.
func dpkgRow(f []string) (Package, bool) {
	ok := match(reName, f[0]) && match(reVersion, f[1]) && match(reArch, f[2]) &&
		match(reName, f[3]) && match(reVersion, f[4])
	return Package{f[0], f[1], f[2], f[3], f[4]}, ok
}

// reAptName is the name of an apt update row: a package name, or "name:arch" for a package of a foreign
// architecture whose upgrade differs from the native one (or that has no native one).
var reAptName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?$`)

// ParseUpgradable parses the patchsight.apt.upgradable item.
func ParseUpgradable(s string) (Result[Upgradable], error) {
	return parseUpgradable(s, "apt-upgradable", reAptName, reVersion, reSuite)
}

// parseUpgradable is the parser of the apt-upgradable and rpm-updates items (same four fields; only the
// grammar of the package name, the versions and the last field differs).
func parseUpgradable(s, kind string, nameRe, verRe, lastRe *regexp.Regexp) (Result[Upgradable], error) {
	return parseWire(s, kind, 4, func(f []string) (Upgradable, bool) {
		// The last field may be empty. Zabbix strips trailing whitespace from the
		// item value, so the last line can lose its trailing tab: accept 3
		// fields as an empty last field.
		if len(f) == 3 {
			f = append(f, "")
		}
		ok := match(nameRe, f[0]) && match(verRe, f[1]) && match(verRe, f[2]) && match(lastRe, f[3])
		return Upgradable{f[0], f[1], f[2], f[3]}, ok
	})
}

// ParseDocker parses the patchsight.docker.containers item.
//
// A line has ten fields: name, image reference, image digest, compose project,
// state, compose working directory, compose config files, image ID, image source
// label, image version label. An agent from before the image version sends nine, one from before the image source sends eight, one from before the image ID sends seven, one from before the two compose labels sends
// five; a line with six or with trailing empty fields stripped by Zabbix is read
// the same way (the missing ones are empty). A label value that is not valid is
// dropped, the container line stays. The image ID must be empty or sha256:<64 hex>.
func ParseDocker(s string) (Result[Container], error) {
	return parseWire(s, "docker", 10, func(f []string) (Container, bool) {
		for len(f) < 10 {
			f = append(f, "")
		}
		ok := match(reCName, f[0]) && match(reImage, f[1]) && match(reDigest, f[2]) &&
			match(reProject, f[3]) && match(reState, f[4]) && match(reDigest, f[7])
		return Container{Name: f[0], ImageRef: f[1], ImageDigest: f[2], ComposeProject: f[3], State: f[4],
			ComposeWorkingDir: CleanComposePath(f[5]), ComposeConfigFiles: CleanComposeFiles(f[6]), ImageID: f[7],
			ImageSource: CleanImageSource(f[8]), ImageVersion: CleanImageVersion(f[9])}, ok
	})
}

// Limits of the compose label values.
const (
	MaxComposePathBytes  = 512
	MaxComposeFilesBytes = 2048
)

// CleanComposePath returns p if it is an absolute path of at most
// MaxComposePathBytes without control characters, ".." elements, backslash or
// invalid UTF-8, else "". An automation may use the value as a directory: it
// is still host input and never trusted beyond that shape.
func CleanComposePath(p string) string {
	if p == "" || len(p) > MaxComposePathBytes || p[0] != '/' || !utf8.ValidString(p) || strings.ContainsFunc(p, func(r rune) bool {
		return unicode.IsControl(r) || r == '\\' || r == utf8.RuneError
	}) {
		return ""
	}
	for _, e := range strings.Split(p, "/") {
		if e == ".." {
			return ""
		}
	}
	return p
}

// CleanComposeFiles returns the comma separated list of absolute paths fs
// (Docker joins the config files of a project with commas), or "" if it is
// longer than MaxComposeFilesBytes or any element fails CleanComposePath.
func CleanComposeFiles(fs string) string {
	if fs == "" || len(fs) > MaxComposeFilesBytes {
		return ""
	}
	for _, p := range strings.Split(fs, ",") {
		if CleanComposePath(p) == "" {
			return ""
		}
	}
	return fs
}

// OutOfDistro is an installed package whose installed version does not come from
// a Debian/Ubuntu archive (third-party repository, or only in dpkg's status
// file: Origin "dpkg-status"). Trivy does not cover it.
type OutOfDistro struct {
	Name, Version, Origin string
	// Label (Release "l=") and Repo ("host/path suite" of the apt source) come from agents that report the
	// repository; both are empty for older agents and for "dpkg-status".
	Label, Repo string
}

// Origins is the parsed patchsight.dpkg.origin item. Known is false when the
// host has no Debian/Ubuntu archive configured (or apt's lists are missing):
// then the origin of the packages cannot be judged and Packages is empty.
type Origins struct {
	// Absent: the host has no such package manager (see Result.Absent); nothing else is set.
	Absent   bool
	Known    bool
	Packages []OutOfDistro
	Rejected int
}

// MaxUnreadable bounds the "@unreadable" lines kept per item and per host.
const MaxUnreadable = 200

// MaxPathRows bounds the unmanaged-files and unmanaged-procs items (the agent
// scripts emit at most 200).
const MaxPathRows = 1000

// ParseDpkgOrigin parses the patchsight.dpkg.origin item: the header, a
// "@distro\tknown|unknown" line, then one row per out-of-distro package.
func ParseDpkgOrigin(s string) (Origins, error) {
	return parseOrigins(s, "dpkg-origin", reName, reVersion)
}

// parseOrigins is the parser of the dpkg-origin and rpm-origin items (same
// format; only the grammar of the package name and version differs).
func parseOrigins(s, kind string, nameRe, verRe *regexp.Regexp) (Origins, error) {
	var o Origins
	s, err := decode(s)
	if err != nil {
		return o, err
	}
	parts := strings.SplitN(strings.TrimSuffix(s, "\n"), "\n", 3)
	if parts[0] != "#pw-v1 "+kind || len(parts) < 2 {
		return o, ErrBadHeader
	}
	switch parts[1] {
	case "@absent":
		if len(parts) != 2 {
			return o, ErrBadHeader
		}
		o.Absent = true
		return o, nil
	case "@distro\tknown":
		o.Known = true
	case "@distro\tunknown":
	default:
		return o, ErrBadHeader
	}
	body := parts[0]
	if len(parts) == 3 {
		body += "\n" + parts[2]
	}
	r, err := parse(body, kind, 5, func(f []string) (OutOfDistro, bool) {
		p := OutOfDistro{Name: f[0], Version: f[1], Origin: f[2]}
		ok := match(nameRe, f[0]) && match(verRe, f[1]) && match(reOrigin, f[2])
		if len(f) == 5 { // newer agents; the old format has 3 fields
			p.Label, p.Repo = f[3], f[4]
			ok = ok && (p.Label == "" || match(reOrigin, p.Label)) && (p.Repo == "" || match(reRepo, p.Repo))
		}
		return p, ok
	})
	if err != nil {
		return o, err
	}
	o.Rejected = r.Rejected
	if o.Known {
		o.Packages = r.Items
	} else {
		o.Rejected += len(r.Items) // rows are not allowed without a known distro
	}
	return o, nil
}

// ParseUnmanagedFiles parses the patchsight.unmanaged.files item: one
// absolute path per line, software outside the package manager under /opt and /usr/local,
// and executables in /home, /root, /tmp, /var/tmp and /dev/shm.
func ParseUnmanagedFiles(s string) (Result[string], error) { return parsePaths(s, "unmanaged-files") }

// ParseUnmanagedProcs parses the patchsight.unmanaged.procs item: one
// absolute path per line, executables (or interpreter scripts) of running
// processes that no package owns, and every program that runs from /home, /root, /tmp, /var/tmp or
// /dev/shm. A path may end with " (deleted)": the file is gone but the program still runs.
func ParseUnmanagedProcs(s string) (Result[string], error) { return parsePaths(s, "unmanaged-procs") }

// Classes of a path in the unmanaged-files item (see lab/agent/pw-classify.sh). They are decided by file properties on the host.
const (
	PathOwnScript    = "own-script"    // a small shell or Python script in /usr/local/bin or /usr/local/sbin
	PathComposeStack = "compose-stack" // a folder with a Compose file; its containers are scanned by the Docker items
	PathDataDir      = "data-dir"      // a data folder (below /srv, /var/www/html, FHS data folders) without any program
)

// MaxPathClasses bounds the "@class" lines kept per item and per host.
const MaxPathClasses = 200

// PathClassKnown reports whether c is a class that PatchSight knows.
func PathClassKnown(c string) bool {
	return c == PathOwnScript || c == PathComposeStack || c == PathDataDir
}

// parseClass reads "@class <class> <path>" (and nothing else) from one line.
func parseClass(line string) (class, path string, ok bool) {
	rest, found := strings.CutPrefix(line, "@class ")
	if !found {
		return "", "", false
	}
	class, path, ok = strings.Cut(rest, " ")
	return class, path, ok && PathClassKnown(class) && match(rePath, path) && !strings.HasSuffix(path, " (deleted)")
}

// reRootHelper is the text after "@root-helper " (lab/agent/pw-unmanaged-files.sh).
var reRootHelper = regexp.MustCompile(`^((ok|stale) [0-9]{1,10}|missing|failed [A-Za-z0-9 ._+/@-]{1,120})$`)

// rootHelperMaxAge is ROOT_MAXAGE of lab/agent/pw-unmanaged-files.sh: an older result is "stale", never "ok".
const rootHelperMaxAge = 3600

func tooOldForOK(age string) bool {
	n, err := strconv.ParseInt(age, 10, 64)
	return err != nil || n > rootHelperMaxAge
}

// Reasons of a "@truncated" line of the unmanaged items.
const (
	CutCap        = "cap"        // the agent stopped at its cap of paths
	CutTime       = "time"       // the search of the home and temporary folders ran out of time
	CutUnreadable = "unreadable" // more "@unreadable" lines than the agent prints
)

// parseCut reads "@truncated", "@truncated <reason> <n>" (and nothing else) from one line.
func parseCut(line string) (reason string, listed int, ok bool) {
	rest, found := strings.CutPrefix(line, "@truncated")
	if !found {
		return "", 0, false
	}
	if rest == "" {
		return CutCap, 0, true
	}
	f := strings.Fields(rest)
	if rest[0] != ' ' || len(f) != 2 || (f[0] != CutCap && f[0] != CutTime && f[0] != CutUnreadable) {
		return "", 0, false
	}
	n, err := strconv.Atoi(f[1])
	if err != nil || n < 0 || n > MaxPathRows*4 {
		return "", 0, false
	}
	return f[0], n, true
}

func parsePaths(s, kind string) (Result[string], error) {
	cut := false
	cutReason, cutListed := "", 0
	var unread []string
	var classes map[string]string
	helper, badHelper := "", false
	marks := 0 // marker lines: the parser counted each one as a rejected row
	r, err := parseWire(s, kind, 1, func(f []string) (string, bool) {
		if strings.HasPrefix(f[0], "@class ") && kind == "unmanaged-files" {
			marks++
			// An unknown class or a bad line is dropped without a note: the path stays unclassified, that is, unknown.
			if c, p, ok := parseClass(f[0]); ok && len(classes) < MaxPathClasses {
				if classes == nil {
					classes = map[string]string{}
				}
				classes[p] = c
			}
			return "", false
		}
		// A bad helper line counts as a rejected line and makes the state "failed": the list is then not complete. A second line or an "ok"
		// older than the agent ever reports as ok contradicts itself: it is rejected and the state is "failed".
		if h, ok := strings.CutPrefix(f[0], "@root-helper "); ok && kind == "unmanaged-files" && reRootHelper.MatchString(h) {
			switch age, isOK := strings.CutPrefix(h, "ok "); {
			case helper != "":
				helper = "failed contradictory state lines"
			case isOK && tooOldForOK(age):
				helper = "failed impossible state line"
			default:
				marks++
				helper = h
			}
			return "", false
		}
		if strings.HasPrefix(f[0], "@root-helper") && kind == "unmanaged-files" {
			badHelper = true // a state line that cannot be read: rejected, and the helper is never "ok"
			return "", false
		}
		if reason, n, ok := parseCut(f[0]); ok {
			if !cut || reason == CutCap { // the agent's cap is the more serious one
				cutReason, cutListed = reason, n
			}
			cut = true
			marks++
			return "", false
		}
		if p, ok := strings.CutPrefix(f[0], "@unreadable "); ok && kind == "unmanaged-files" && match(rePath, p) {
			marks++
			if len(unread) < MaxUnreadable {
				unread = append(unread, p)
			} else if !cut {
				cut, cutReason, cutListed = true, CutUnreadable, MaxUnreadable
			}
			return "", false
		}
		return f[0], match(rePath, f[0])
	})
	if err == nil && len(r.Items)+r.Rejected > MaxPathRows {
		return Result[string]{}, ErrTooManyRows
	}
	r.Rejected -= marks // a marker line is no rejected row
	r.Unreadable = unread
	r.Classes = classes
	if badHelper {
		helper = "failed unreadable state line"
	}
	r.RootHelper = helper
	if cut {
		r.Truncated, r.CutReason, r.CutListed = true, cutReason, cutListed
	}
	return r, err
}

// ParseReboot parses the reboot flag: exactly "0" or "1" (whitespace trimmed).
func ParseReboot(s string) (bool, error) {
	s, err := decode(s)
	if err != nil {
		return false, err
	}
	if len(s) > 16 {
		return false, errors.New("inventory: reboot value too long")
	}
	switch strings.TrimSpace(s) {
	case "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, errors.New("inventory: reboot value must be 0 or 1")
}

// VirtNone is the container value of a host that is not in a container.
const VirtNone = "none"

// ContainerTypes are the container types the agent item patchsight.virt.container
// may report (systemd-detect-virt -c names). Any other value is rejected, so a
// garbled or hostile value can never mark a host as a container.
var ContainerTypes = []string{"lxc", "lxc-libvirt", "systemd-nspawn", "docker", "podman", "openvz", "wsl", "rkt", "proot", "pouch", "container-other"}

// parseVirt is the shared parser of the container and machine types; kind names the value in errors.
func parseVirt(s, kind string, known []string) (string, error) {
	s, err := decode(s)
	if err != nil {
		return "", err
	}
	if len(s) > 64 {
		return "", fmt.Errorf("inventory: %s value too long", kind)
	}
	v := strings.TrimSpace(s)
	if v == VirtNone || slices.Contains(known, v) {
		return v, nil
	}
	return "", fmt.Errorf("inventory: %s value is not a known %s type", kind, kind)
}

// ParseVirtContainer parses the container type of the host: one of
// ContainerTypes, or "none" (not a container). The value is trimmed and must be
// lower case already; anything else is an error (= unknown, never a container).
func ParseVirtContainer(s string) (string, error) { return parseVirt(s, "container", ContainerTypes) }

// MachineTypes are the virtual machine types the agent item patchsight.virt.machine
// may report (systemd-detect-virt -v names). Any other value is rejected, so a
// garbled or hostile value can never label a host as a VM.
var MachineTypes = []string{"kvm", "qemu", "vmware", "microsoft", "oracle", "xen", "bochs", "uml", "parallels", "bhyve", "qnx", "acrn", "powervm", "apple", "sre", "google", "amazon", "zvm", "vm-other"}

// ParseVirtMachine parses the machine type of the host: one of MachineTypes
// (a virtual machine), or "none" (physical hardware). The value is trimmed and
// must be lower case already; anything else is an error (= unknown, never a guess).
func ParseVirtMachine(s string) (string, error) { return parseVirt(s, "machine", MachineTypes) }

func match(re *regexp.Regexp, s string) bool {
	return len(s) <= MaxFieldBytes && re.MatchString(s)
}

// parseWire decodes the wire value (decode) and parses it.
func parseWire[T any](wire, kind string, nfields int, row func([]string) (T, bool)) (Result[T], error) {
	s, err := decode(wire)
	if err != nil {
		return Result[T]{}, err
	}
	return parse(s, kind, nfields, row)
}

// parse checks the header, splits lines and fields, and hands each field
// slice to row. Lines with the wrong field count or a failing row are counted
// as rejected.
//
// For apt-upgradable a line may have one field less (empty last field); row
// pads it.
func parse[T any](s, kind string, nfields int, row func([]string) (T, bool)) (Result[T], error) {
	var res Result[T]
	s = strings.TrimSuffix(s, "\n")
	lines := strings.Split(s, "\n")
	if lines[0] != "#pw-v1 "+kind {
		return res, ErrBadHeader
	}
	lines = lines[1:]
	if len(lines) == 1 && lines[0] == "@absent" {
		res.Absent = true
		return res, nil
	}
	if len(lines) > MaxLines {
		return res, ErrTooManyRows
	}
	for _, line := range lines {
		if kind == "git" && line == "@truncated" {
			res.Truncated = true
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != nfields && !(kind == "apt-upgradable" && len(f) == nfields-1) && !(kind == "docker" && len(f) >= 5 && len(f) < nfields) && !(kind == "dpkg-origin" && len(f) == 3) && !(kind == "rpm-origin" && len(f) == 3) && !(kind == "git" && len(f) == nfields-1) && !(kind == "rpm" && len(f) == nfields-1) && !(kind == "rpm-updates" && len(f) == nfields-1) {
			res.Rejected++
			continue
		}
		item, ok := row(f)
		if !ok {
			res.Rejected++
			continue
		}
		res.Items = append(res.Items, item)
	}
	return res, nil
}

// MaxOSBytes limits the system.sw.os.get value.
const MaxOSBytes = 64 << 10

var (
	rePretty = regexp.MustCompile(`^[A-Za-z0-9 ._/()+-]{1,128}$`)
	reDebian = regexp.MustCompile(`^Debian GNU/Linux ([0-9]{1,2})(?: |$)`)
	reUbuntu = regexp.MustCompile(`^Ubuntu ([0-9]{2}\.[0-9]{2})(?:\.[0-9]+)?(?: |$)`)
)

// Arch Linux is a rolling release: it has no release number. Only the exact
// PRETTY_NAME of the distribution counts. Derivatives (Manjaro, EndeavourOS,
// Arch Linux ARM) keep their own repositories and package versions, so the
// Arch Linux Security Tracker does not describe them.
const (
	OSArch        = "arch"
	OSArchVersion = "rolling"
	archPretty    = "Arch Linux"
)

// OS identifies the distribution of a host. ID and Version are what Trivy
// needs ("debian" + major, "ubuntu" + "YY.MM", the RPM ids of rpm.go); both are empty for a
// distribution PatchSight cannot match (Pretty is still set). An Arch Linux host
// is "arch" + "rolling": Trivy has no data for it, the Arch Linux Security
// Tracker matcher (package archsec) scans it.
type OS struct {
	ID, Version, Pretty string
}

// Supported reports whether Trivy can match this OS (an Arch Linux host is
// matched by the Arch Linux Security Tracker, not by Trivy: see IsArch).
func (o OS) Supported() bool { return o.ID != "" && o.ID != OSArch }

// IsArch reports whether the host runs Arch Linux.
func (o OS) IsArch() bool { return o.ID == OSArch }

// ParseOS parses the system.sw.os.get item: a JSON object of which only
// os_type and product_name are used. Unknown fields are ignored (Zabbix adds
// kernel details), everything used is validated.
func ParseOS(s string) (OS, error) {
	var o OS
	s, err := decode(s)
	if err != nil {
		return o, err
	}
	if len(s) > MaxOSBytes {
		return o, ErrTooLarge
	}
	var v struct {
		OSType      string `json:"os_type"`
		ProductName string `json:"product_name"`
	}
	dec := json.NewDecoder(strings.NewReader(s))
	if err := dec.Decode(&v); err != nil {
		return o, fmt.Errorf("inventory: os json: %w", err)
	}
	if dec.More() {
		return o, errors.New("inventory: os json: trailing data")
	}
	if !rePretty.MatchString(v.ProductName) {
		return o, errors.New("inventory: os product_name missing or has invalid characters")
	}
	if v.OSType != "linux" {
		// FreeBSD, Windows or any other kernel: the host reports its OS, but PatchSight has no package
		// list or advisory data for it. It is kept with its name and no ID: "OS not supported", never clean.
		return OS{Pretty: v.ProductName}, nil
	}
	return OSFromPretty(v.ProductName), nil
}

// OSFromPretty maps a PRETTY_NAME to the OS PatchSight can match (ID and Version empty for
// any other distribution). It is the one mapping of the host OS item. The caller has checked that pretty has the shape rePretty allows.
func OSFromPretty(pretty string) OS {
	o := OS{Pretty: pretty}
	if m := reDebian.FindStringSubmatch(pretty); m != nil {
		o.ID, o.Version = "debian", m[1]
	} else if m := reUbuntu.FindStringSubmatch(pretty); m != nil {
		o.ID, o.Version = "ubuntu", m[1]
	} else if m := reAlpine.FindStringSubmatch(pretty); m != nil {
		o.ID, o.Version = OSAlpine, m[1]
	} else if pretty == archPretty {
		o.ID, o.Version = OSArch, OSArchVersion
	} else if id, ver, ok := rpmOS(pretty); ok {
		o.ID, o.Version = id, ver
	}
	return o
}

// IsLocalImage reports whether the stored scan reference of the container is the one of an image that an older
// version scanned from the package list of the host (images.IsLocalScanRef). Only a last known container list can
// still have one.
func (c Container) IsLocalImage() bool { return images.IsLocalScanRef(c.ScanRef) }
