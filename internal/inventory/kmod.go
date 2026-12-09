package inventory

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Limits of the patchsight.kmod item (the agent script keeps below them).
const (
	MaxKmodModules = 500
	maxKmodText    = 128
	maxKmodPath    = 256
	// KmodFormat is the only format version the parser reads.
	KmodFormat = 1
)

// ErrKmodFormat: the item is JSON but not format 1 (an agent newer than PatchSight).
var ErrKmodFormat = errors.New("inventory: kmod item has an unknown format version")

var (
	kmodNameRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	kmodTaintRe = regexp.MustCompile(`^[A-Z]{0,16}$`)
	kmodIfaceRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,32}$`)
)

// KmodScan is the parsed patchsight.kmod item: the kernel modules, DKMS builds and NIC drivers one host
// reports about itself (docs/ZABBIX-KEYS.md, "kmod"). All text is untrusted.
type KmodScan struct {
	Format    int    `json:"format"`
	Generated string `json:"generated"`
	// Container is the container type the host reports (systemd-detect-virt -c, one of ContainerTypes), or ""
	// = not a container or not known. An old agent has no such field: "". Only a known type is kept.
	Container string       `json:"container"`
	Modules   []KmodModule `json:"modules"`
	DKMSLines []string     `json:"dkms"`
	NICs      []KmodNIC    `json:"nics"`
	Errors    []string     `json:"errors"`

	// DKMS is DKMSLines, parsed. Lines that no known format fits are dropped.
	DKMS []KmodDKMS `json:"-"`
	// GeneratedAt is Generated, parsed.
	GeneratedAt time.Time `json:"-"`
}

// KmodModule is one loaded kernel module.
type KmodModule struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	SrcVersion string `json:"srcversion"`
	Vermagic   string `json:"vermagic"`
	Path       string `json:"path"`  // "" = not known (built in, or modinfo is not installed)
	Taint      string `json:"taint"` // taint flags from /proc/modules, for example "OE"
	Owner      string `json:"owner"` // package that owns the file ("" = none or not asked)

	// OutOfTree: the module may not come with the kernel package and no package owns it, so no CVE
	// scan covers it. Set by the parser, see ModuleOutOfTree.
	OutOfTree bool `json:"-"`
}

// KmodDKMS is one entry of "dkms status".
type KmodDKMS struct {
	Name, Version, Kernel, Arch, State string
}

// KmodNIC is the driver bound to one network interface.
type KmodNIC struct {
	Iface   string `json:"iface"`
	Driver  string `json:"driver"`
	Version string `json:"version"`
}

// ModuleOutOfTree reports whether a module is built outside the kernel tree and is not owned by a
// package. A module is a candidate when the kernel marks it as out-of-tree (taint flag O) or as
// unsigned (E), or when its file is not below a "kernel/" directory (updates/, extra/, dkms/, misc/ ...).
// An owning package takes it out again: the package, with its CVEs, covers the module. A false alarm
// is better than a missed vulnerability, so an unknown case counts as out-of-tree.
func ModuleOutOfTree(taint, path, owner string) bool {
	if owner != "" {
		return false
	}
	if strings.ContainsAny(taint, "OE") {
		return true
	}
	return path != "" && !strings.Contains(path, "/kernel/")
}

// ParseKmod parses the patchsight.kmod item: the header "#pw-v1 kmod" and one JSON document. A value of
// another format version, with a bad timestamp, a bad module name, a duplicate, or beyond the limits is
// rejected as a whole: the host is then not covered, never clean. Text is cut to a safe length and
// control characters are removed.
func ParseKmod(s string) (KmodScan, error) {
	return ParseAgent[KmodScan](s, "kmod", KmodFormat, ErrKmodFormat)
}

func (k *KmodScan) setGenerated(t time.Time) { k.GeneratedAt = t }

func (k *KmodScan) check() error {
	if len(k.Modules) > MaxKmodModules || len(k.Errors) > 300 || len(k.DKMSLines) > 300 || len(k.NICs) > 200 {
		return ErrTooManyRows
	}
	seen := make(map[string]bool, len(k.Modules))
	for _, m := range k.Modules {
		if !kmodNameRe.MatchString(m.Name) {
			return fmt.Errorf("%w: kmod name", ErrBadHeader)
		}
		if !kmodTaintRe.MatchString(m.Taint) {
			return fmt.Errorf("%w: kmod taint", ErrBadHeader)
		}
		if seen[m.Name] {
			return fmt.Errorf("%w: kmod duplicate", ErrBadHeader)
		}
		seen[m.Name] = true
	}
	for _, n := range k.NICs {
		if !kmodIfaceRe.MatchString(n.Iface) || !kmodNameRe.MatchString(n.Driver) {
			return fmt.Errorf("%w: kmod nic", ErrBadHeader)
		}
	}
	return nil
}

func (k *KmodScan) clip() {
	if !slices.Contains(ContainerTypes, strings.TrimSpace(k.Container)) {
		k.Container = ""
	}
	k.Container = strings.TrimSpace(k.Container)
	cut := func(s *string, max int) {
		v := strings.TrimSpace(printable(*s))
		if len(v) > max {
			v = v[:max]
		}
		*s = v
	}
	for i := range k.Errors {
		cut(&k.Errors[i], maxKmodText)
	}
	for i := range k.Modules {
		m := &k.Modules[i]
		for _, s := range []*string{&m.Version, &m.SrcVersion, &m.Vermagic, &m.Owner} {
			cut(s, maxKmodText)
		}
		cut(&m.Path, maxKmodPath)
		m.OutOfTree = ModuleOutOfTree(m.Taint, m.Path, m.Owner)
	}
	for i := range k.NICs {
		cut(&k.NICs[i].Version, maxKmodText)
	}
	for _, l := range k.DKMSLines {
		if d, ok := parseDKMSLine(l); ok {
			k.DKMS = append(k.DKMS, d)
		}
	}
}

// parseDKMSLine reads one line of "dkms status". Known formats:
//
//	nvidia/535.54.03, 6.1.0-18-amd64, x86_64: installed
//	nvidia, 535.54.03, 6.1.0-18-amd64, x86_64: installed
//	nvidia/535.54.03: added
func parseDKMSLine(l string) (KmodDKMS, bool) {
	l = strings.TrimSpace(printable(l))
	head, state, ok := strings.Cut(l, ":")
	if !ok {
		return KmodDKMS{}, false
	}
	// "state" is the text after the last colon; a version never has one, so the first colon is it.
	state = strings.TrimSpace(state)
	state, _, _ = strings.Cut(state, " ") // "installed (WARNING! Diff between built and installed module!)"
	parts := strings.Split(head, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	var d KmodDKMS
	if name, ver, ok := strings.Cut(parts[0], "/"); ok && len(parts) <= 3 {
		d.Name, d.Version = name, ver
		rest := parts[1:]
		if len(rest) > 0 {
			d.Kernel = rest[0]
		}
		if len(rest) > 1 {
			d.Arch = rest[1]
		}
	} else if len(parts) >= 2 {
		d.Name, d.Version = parts[0], parts[1]
		if len(parts) > 2 {
			d.Kernel = parts[2]
		}
		if len(parts) > 3 {
			d.Arch = parts[3]
		}
	} else {
		return KmodDKMS{}, false
	}
	d.State = state
	if !kmodNameRe.MatchString(d.Name) || d.Version == "" || len(d.Version) > maxKmodText || len(d.Kernel) > maxKmodText || len(d.Arch) > 32 || len(d.State) > 32 {
		return KmodDKMS{}, false
	}
	return d, true
}
