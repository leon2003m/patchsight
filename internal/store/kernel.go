package store

import (
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Kernel builds and the "not booted" mark (docs/KERNEL-NOISE.md).
//
// The agent script lab/agent/pw-reboot-required.sh answers 0 only when the
// booted kernel is not older than any installed kernel image of its flavour
// and is itself installed. So with the reboot flag known and false, every
// installed image that has a newer image of the same flavour is not booted.
// With the flag true or unknown nothing is marked: any installed build might
// be the booted one (a false alarm beats a missed vulnerability).

// KernelFixText is the fix text of a finding of a kernel build that is not booted.
const KernelFixText = "old kernel, not booted: remove it (apt autoremove --purge)"

// ContainerKernelFixText is the fix text of a finding of a kernel package of a
// host that is a container (LXC, Docker, ...): the host runs the kernel of its
// hypervisor, so the installed kernel packages are never the running kernel.
const ContainerKernelFixText = "no effect in a container: it runs the host's kernel; patch the host kernel"

// Booted states of a KernelBuild.
const (
	KernelBooted    = "booted"
	KernelNotBooted = "not booted"
	KernelUnknown   = "unknown"
	// KernelContainer: the host is a container, the build is never the running kernel.
	KernelContainer = "container, no effect"
)

// reKernelPackage matches the kernel packages whose name carries a version:
// images, modules, headers, tools and sources of Debian/Ubuntu kernels
// ("linux-image-6.8.0-87-generic", "linux-modules-extra-6.8.0-87-generic",
// "linux-headers-6.8.0-87") and of Proxmox VE ("proxmox-kernel-6.8.12-4-pve-signed",
// "pve-headers-6.2.16-3-pve"; the series package proxmox-kernel-6.8 matches too). Metapackages (linux-image-generic, linux-tools-common)
// do not match: they carry no kernel, so they never count as "the kernel" of a host.
var reKernelPackage = regexp.MustCompile(`^(?:linux-(?:image|image-unsigned|headers|modules|modules-extra|modules-iwlwifi|tools|cloud-tools|buildinfo|source)|proxmox-kernel|proxmox-headers|pve-kernel|pve-headers)-[0-9]`)

// IsKernelPackage reports whether name is a versioned package of the kernel
// family (linux-image-6.8.0-*, linux-modules-*, linux-headers-*, linux-tools-*,
// proxmox-kernel-*, pve-kernel-* ...). linux-libc-dev, linux-base,
// linux-firmware and the metapackages are not: they are user space.
func IsKernelPackage(name string) bool { return reKernelPackage.MatchString(name) }

// IsContainerNoEffectPackage reports whether a finding on name has no effect in
// a container, and whether an old build is marked not booted on any host: a kernel image, modules, headers, buildinfo or source package
// (and the Proxmox equivalents). It is narrower than IsKernelPackage:
// linux-tools-* and linux-cloud-tools-* ship programs (perf, bpftool, ...) that
// run in user space whichever kernel is booted, so they keep their tier (a
// false alarm beats a hidden finding). Store, fixplan and proprank all use this
// predicate for the container rule, so every layer agrees.
func IsContainerNoEffectPackage(name string) bool {
	return IsKernelPackage(name) && !strings.HasPrefix(name, "linux-tools-") && !strings.HasPrefix(name, "linux-cloud-tools-")
}

// systemContainerTypes are the container types that share the kernel of their
// hypervisor (a system container: it runs init and a whole distribution, and the
// agent reports its packages). The kernel packages in it never run, so the
// kernel findings of such a host are not its to fix: they are listed apart as
// "in the host kernel" and not counted (docs/KERNEL-NOISE.md). Application
// containers (docker, podman) keep the older rule: tier plan, counted.
var systemContainerTypes = []string{"lxc", "lxc-libvirt", "systemd-nspawn", "openvz"}

// IsSystemContainer reports whether the container type (hosts.virt_container) is a system container.
func IsSystemContainer(virt string) bool { return slices.Contains(systemContainerTypes, virt) }

// systemContainerSQL is the list of systemContainerTypes as a SQL tuple.
const systemContainerSQL = `('lxc','lxc-libvirt','systemd-nspawn','openvz')`

// IsHostKernelPackage reports whether a binary package belongs to the kernel
// source of a host: every IsKernelPackage name (images, modules, headers, tools,
// buildinfo, source, the Proxmox equivalents) and linux-libc-dev. A finding group
// of a system container whose binaries are all such packages is a finding in the
// host kernel (the CVE is one of the kernel source package). linux-tools-* are in:
// the CVEs of one kernel build are the same for all its binaries, so a group with
// a tools binary is still the kernel's. The group is listed apart, never hidden.
func IsHostKernelPackage(name string) bool { return IsKernelPackage(name) || name == "linux-libc-dev" }

// noEffectPkgSQLConst is IsHostKernelPackage as a SQL condition on the column
// pkg (a test keeps both equal).
const noEffectPkgSQLConst = `(pkg GLOB 'linux-image-[0-9]*' OR pkg GLOB 'linux-image-unsigned-[0-9]*' OR pkg GLOB 'linux-headers-[0-9]*' OR pkg GLOB 'linux-modules-[0-9]*'
 OR pkg GLOB 'linux-modules-extra-[0-9]*' OR pkg GLOB 'linux-modules-iwlwifi-[0-9]*' OR pkg GLOB 'linux-buildinfo-[0-9]*' OR pkg GLOB 'linux-source-[0-9]*'
 OR pkg GLOB 'linux-tools-[0-9]*' OR pkg GLOB 'linux-cloud-tools-[0-9]*' OR pkg='linux-libc-dev'
 OR pkg GLOB 'proxmox-kernel-[0-9]*' OR pkg GLOB 'proxmox-headers-[0-9]*' OR pkg GLOB 'pve-kernel-[0-9]*' OR pkg GLOB 'pve-headers-[0-9]*')`

// hostKernelGroupSQL is true for a group (inside GROUP BY host, ...) of a host
// that is a system container whose binaries are all kernel-source packages (IsHostKernelPackage).
func hostKernelGroupSQL() string { return hostKernelGroupSQLConst }

// ContainerKernelBuilds returns the group keys (source name and version, and
// the package itself) of every kernel package of a host that is a container.
// All of them are without effect: the running kernel is the host's. The key is
// only a candidate: a finding group is marked only when every binary of the
// group is itself a IsContainerNoEffectPackage (see hostGroups).
func ContainerKernelBuilds(pkgs []KernelPkg) map[[2]string]bool {
	var out map[[2]string]bool
	for _, p := range pkgs {
		if !IsContainerNoEffectPackage(p.Name) {
			continue
		}
		if out == nil {
			out = map[[2]string]bool{}
		}
		sn, sv := p.SourceName, p.SourceVersion
		if sn == "" {
			sn, sv = p.Name, p.Version
		}
		out[[2]string{sn, sv}] = true
		out[[2]string{p.Name, p.Version}] = true
	}
	return out
}

// KernelPkg is an installed package of a host (the fields the kernel logic needs).
type KernelPkg struct {
	Name, Version, SourceName, SourceVersion string
}

// KernelBuild is one installed kernel build: the source package and version
// the kernel image packages come from.
type KernelBuild struct {
	SourceName, SourceVersion string
	Image                     string // name of one image package of the build
	Version                   string // package version of the image
	Flavour                   string // generic, amd64, pve, ...
	State                     string // KernelBooted | KernelNotBooted | KernelUnknown
	CVEs, Fixed               int    // grouped CVEs of the build, of them with a fix in a newer build
}

// Label is "linux 6.8.0-87.88".
func (b KernelBuild) Label() string { return b.SourceName + " " + b.SourceVersion }

var (
	reProxmoxImage = regexp.MustCompile(`^(?:proxmox-kernel|pve-kernel)-([0-9][0-9.]*-[0-9]+-.*?)(?:-signed)?$`)
	reDebImage     = regexp.MustCompile(`^linux-image-(?:unsigned-)?([0-9].*)$`)
	reFlavour      = regexp.MustCompile(`^[0-9][^-]*(?:-[0-9]+)?-?`)
)

// kernelRelease returns the release ("6.8.0-87-generic", "6.8.12-4-pve") of a
// kernel image package name, ok=false for everything else. Meta packages
// (linux-image-generic, linux-image-amd64, proxmox-kernel-6.8, pve-kernel-6.2:
// no version and ABI number), -dbg/-dbgsym and -template packages are no images.
func kernelRelease(name string) (release string, ok bool) {
	if strings.HasSuffix(name, "-dbg") || strings.HasSuffix(name, "-dbgsym") || strings.HasSuffix(name, "-template") {
		return "", false
	}
	if m := reProxmoxImage.FindStringSubmatch(name); m != nil {
		return m[1], true
	}
	if m := reDebImage.FindStringSubmatch(name); m != nil {
		return m[1], true
	}
	return "", false
}

// kernelFlavour is what follows the version and the ABI number in the release:
// "6.8.0-87-generic" -> "generic". Kernels of different flavours are never
// compared with each other.
func kernelFlavour(release string) string { return reFlavour.ReplaceAllString(release, "") }

// KernelBuilds lists the installed kernel builds of a host (sorted newest
// first within a flavour). reboot is the host's reboot flag, nil = unknown.
// Build identity is the source package and version of the image package
// (the image's own name and version if the inventory has no source).
func KernelBuilds(pkgs []KernelPkg, reboot *bool) []KernelBuild {
	type img struct {
		build KernelBuild
		key   [2]string
	}
	var imgs []img
	seen := map[[2]string]int{}
	for _, p := range pkgs {
		rel, ok := kernelRelease(p.Name)
		if !ok {
			continue
		}
		sn, sv := p.SourceName, p.SourceVersion
		if sn == "" {
			sn, sv = p.Name, p.Version
		}
		k := [2]string{sn, sv}
		if i, dup := seen[k]; dup {
			// unsigned and signed package of one release: keep the highest version
			if CompareDebVersions(p.Version, imgs[i].build.Version) > 0 {
				imgs[i].build.Version, imgs[i].build.Image = p.Version, p.Name
			}
			continue
		}
		seen[k] = len(imgs)
		imgs = append(imgs, img{KernelBuild{SourceName: sn, SourceVersion: sv, Image: p.Name, Version: p.Version, Flavour: kernelFlavour(rel)}, k})
	}
	flavours := map[string]bool{}
	newest := map[string]string{} // flavour -> highest image version
	for _, i := range imgs {
		flavours[i.build.Flavour] = true
		if v, ok := newest[i.build.Flavour]; !ok || CompareDebVersions(i.build.Version, v) > 0 {
			newest[i.build.Flavour] = i.build.Version
		}
	}
	out := make([]KernelBuild, 0, len(imgs))
	for _, i := range imgs {
		b := i.build
		switch {
		case reboot == nil || *reboot:
			b.State = KernelUnknown
		case CompareDebVersions(b.Version, newest[b.Flavour]) < 0:
			b.State = KernelNotBooted
		case len(flavours) == 1:
			// the flag guarantees the booted kernel is the newest of its flavour;
			// with several flavours installed we cannot tell which one runs
			b.State = KernelBooted
		default:
			b.State = KernelUnknown
		}
		out = append(out, b)
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].Flavour != out[b].Flavour {
			return out[a].Flavour < out[b].Flavour
		}
		return CompareDebVersions(out[a].Version, out[b].Version) > 0
	})
	return out
}

// kernelGroupKey identifies the counting unit of a finding: the source build,
// or the package itself when the source is unknown.
func kernelGroupKey(src, srcVer, pkg, installed string) [2]string {
	if src != "" {
		return [2]string{src, srcVer}
	}
	return [2]string{pkg, installed}
}

// InactiveKernelBuilds returns the group keys (source name and version) of the
// kernel builds that are not booted: only when reboot is known and false.
// The package itself is also a key, so findings of a scan from before the
// source was stored (source empty) of the image package are marked too.
func InactiveKernelBuilds(pkgs []KernelPkg, reboot *bool) map[[2]string]bool {
	if reboot == nil || *reboot {
		return nil
	}
	var out map[[2]string]bool
	add := func(k [2]string) {
		if out == nil {
			out = map[[2]string]bool{}
		}
		out[k] = true
	}
	inactive := map[[2]string]bool{}
	for _, b := range KernelBuilds(pkgs, reboot) {
		if b.State == KernelNotBooted {
			inactive[[2]string{b.SourceName, b.SourceVersion}] = true
		}
	}
	for _, p := range pkgs {
		if _, ok := kernelRelease(p.Name); !ok {
			continue
		}
		sn, sv := p.SourceName, p.SourceVersion
		if sn == "" {
			sn, sv = p.Name, p.Version
		}
		if inactive[[2]string{sn, sv}] {
			add([2]string{sn, sv})
			add([2]string{p.Name, p.Version})
		}
	}
	return out
}

// CompareDebVersions compares two Debian package versions (policy 5.6.12):
// -1, 0 or 1. An invalid version compares as plain text for its parts; it
// never panics.
func CompareDebVersions(a, b string) int {
	ea, ua, ra := splitDebVersion(a)
	eb, ub, rb := splitDebVersion(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	if c := debPartCompare(ua, ub); c != 0 {
		return c
	}
	return debPartCompare(ra, rb)
}

func splitDebVersion(v string) (epoch int, upstream, revision string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		n := 0
		for _, c := range e {
			if c < '0' || c > '9' || n > 1<<20 {
				break
			}
			n = n*10 + int(c-'0')
		}
		epoch, v = n, rest
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func debOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	}
	return int(c) + 256
}

func isDigit(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }

func debPartCompare(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a, i)) || (j < len(b) && !isDigit(b, j)) {
			var ca, cb int
			if i < len(a) && !isDigit(a, i) {
				ca = debOrder(a[i])
			}
			if j < len(b) && !isDigit(b, j) {
				cb = debOrder(b[j])
			}
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
			if i < len(a) && !isDigit(a, i) {
				i++
			}
			if j < len(b) && !isDigit(b, j) {
				j++
			}
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		si, sj := i, j
		for isDigit(a, i) {
			i++
		}
		for isDigit(b, j) {
			j++
		}
		if la, lb := i-si, j-sj; la != lb {
			if la < lb {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a[si:i], b[sj:j]); c != 0 {
			return c
		}
	}
	return 0
}

// KernelRebootFixText is the fix text of a kernel group whose fix is already
// installed as a newer build: only the reboot into it is missing.
const KernelRebootFixText = "fixed build installed, reboot to apply"

// RebootPendingBuilds returns, for a host that reports a pending reboot, the
// group keys (source name and version, and the package itself) of the kernel
// builds that have a newer build of the same flavour installed, each mapped to
// the source version of that newest build (the package version when the source
// is unknown). Without a pending reboot it is nil: then nothing is waiting for
// a reboot. Like InactiveKernelBuilds the keys are only candidates: a group is
// "reboot pending" when every binary is a IsContainerNoEffectPackage and the
// newest build's version is not older than the fix of the group.
func RebootPendingBuilds(pkgs []KernelPkg, reboot *bool) map[[2]string]string {
	if reboot == nil || !*reboot {
		return nil
	}
	builds := KernelBuilds(pkgs, reboot)
	type newest struct{ imageVer, srcVer string }
	best := map[string]newest{}
	for _, b := range builds {
		if n, ok := best[b.Flavour]; !ok || CompareDebVersions(b.Version, n.imageVer) > 0 {
			sv := b.SourceVersion
			if sv == "" {
				sv = b.Version
			}
			best[b.Flavour] = newest{b.Version, sv}
		}
	}
	older := map[[2]string]string{}
	for _, b := range builds {
		if n := best[b.Flavour]; CompareDebVersions(b.Version, n.imageVer) < 0 {
			older[[2]string{b.SourceName, b.SourceVersion}] = n.srcVer
		}
	}
	var out map[[2]string]string
	for _, p := range pkgs {
		if _, ok := kernelRelease(p.Name); !ok {
			continue
		}
		sn, sv := p.SourceName, p.SourceVersion
		if sn == "" {
			sn, sv = p.Name, p.Version
		}
		if n, ok := older[[2]string{sn, sv}]; ok {
			if out == nil {
				out = map[[2]string]string{}
			}
			out[[2]string{sn, sv}] = n
			out[[2]string{p.Name, p.Version}] = n
		}
	}
	return out
}

// RebootPending reports whether a kernel group with this fixed version is fixed
// by the newer build already installed (newest is its source version): only the
// reboot is missing. No known fix, or an unknown newest build, is never pending.
func RebootPending(fixed, newest string) bool {
	return fixed != "" && newest != "" && CompareDebVersions(newest, fixed) >= 0
}
