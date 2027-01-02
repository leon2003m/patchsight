package fixplan

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"patchsight/internal/inventory"
	"patchsight/internal/store"
)

// Same grammars as internal/vuln/trivy.go (rePkgName, reVersion): everything
// that reaches the copyable command must match them.
var (
	rePkg = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:-]*$`)
	reVer = regexp.MustCompile(`^[A-Za-z0-9.+:~_^-]+$`)
)

// Upgrade is one binary package to upgrade.
type Upgrade struct {
	Pkg       string
	Installed string
	Target    string // minimum version that fixes all CVEs of the proposal for this package
	CVEs      int
	Severity  string // worst severity
	Note      string // set when the target was a judgement call or apt cannot do the fix as it is
	// Action is what to do (Action*): upgrade with apt, replace a kernel ABI,
	// or remove an obsolete package. Clear is false when the fix is not just
	// "upgrade to Target" or apt is not known to offer it (see Assess).
	Action string
	Clear  bool
}

// Group is the upgrades that come from one source package ("" = unknown).
type Group struct {
	Source   string
	Upgrades []Upgrade
}

// Hint is a follow-up the admin should do after the upgrade.
type Hint struct {
	Text string
	Pkgs []string
	// Disruption is the cost of the follow-up (DisruptRestart or DisruptReboot).
	Disruption int
	// Command is an optional copyable command for the follow-up ("" = none).
	Command string
}

// Opts is the host data Build can use besides the targets and the package
// list. The zero value gives the name-based rules only.
type Opts struct {
	// Apt is what apt offers on the host (nil = not supplied, see Assess).
	Apt *store.HostApt
	// InactiveKernels are the not-booted kernel builds (store.InactiveKernels).
	InactiveKernels map[[2]string]bool
	// Container is the container type of the host ("" = not a container or not
	// known to be one). Its kernel packages (store.IsContainerNoEffectPackage) get
	// ActionContainerKernel: listed with a note, but not in the apt command and
	// not in the reboot hint.
	Container string
}

// Disruption levels of an upgrade, cheapest first.
const (
	DisruptNone    = 0 // nothing to do after the upgrade
	DisruptRestart = 1 // restart the services that use the library (or reboot)
	DisruptReboot  = 2 // reboot needed
)

// Plan is the derived fix for one host's proposal.
type Plan struct {
	Groups  []Group
	Command string // "" if there is nothing safe to print
	Hints   []Hint
	Skipped []string // packages not in the command because name or version failed validation
}

// Packages returns all upgraded binary package names in plan order.
func (p Plan) Packages() []string {
	var out []string
	for _, g := range p.Groups {
		for _, u := range g.Upgrades {
			out = append(out, u.Pkg)
		}
	}
	return out
}

// BuildWith is Build with the host's apt data and kernel state.
func BuildWith(targets []store.ProposalTarget, pkgs []inventory.Package, o Opts) Plan {
	type acc struct {
		Upgrade
		vulns    idSet
		flagged  bool // some target of the package was flagged by ChooseTarget
		inferred int  // worst store.FixInferred* level of the targets (0 = every fix is the scanner's)
	}
	byPkg := map[string]*acc{}
	var order []string
	arch := false // the targets are from the Arch Linux Security Tracker: pacman rules and command
	archTarget := map[string]store.ProposalTarget{}
	for _, t := range targets {
		if t.Pkg == "" || t.FixedVersion == "" {
			continue
		}
		target, note := ChooseTargetForTarget(o.Apt, t)
		if target == "" {
			continue
		}
		arch = arch || IsArch(t)
		a := byPkg[t.Pkg]
		if a == nil {
			a = &acc{Upgrade: Upgrade{Pkg: t.Pkg, Installed: t.Installed}}
			byPkg[t.Pkg] = a
			order = append(order, t.Pkg)
		}
		cmp := compareFor(o.Apt, t)
		if cmp(target, a.Target) > 0 || a.Target == "" {
			a.Target = target
			a.Note = note
		} else if note != "" && cmp(target, a.Target) == 0 {
			a.Note = note
		}
		archTarget[t.Pkg] = t
		a.vulns.add(t.VulnID)
		a.flagged = a.flagged || note != ""
		a.inferred = max(a.inferred, t.FixInferred)
		if sevRank(t.Severity) > sevRank(a.Severity) || a.Severity == "" {
			a.Severity = strings.ToUpper(t.Severity)
		}
	}

	src, srcVer := map[string]string{}, map[string]string{}
	for _, p := range pkgs {
		if p.SourceName != "" {
			src[p.Name], srcVer[p.Name] = p.SourceName, p.SourceVersion
		}
	}
	groups := map[string]*Group{}
	var gorder []string
	for _, name := range order {
		a := byPkg[name]
		a.CVEs = a.vulns.len()
		as := AssessFor(archTarget[name], a.Pkg, a.Installed, a.Target, o.Apt)
		a.Action, a.Clear = as.Action, as.Clear
		if a.flagged {
			// ChooseTarget flagged a target (no newer fixed version listed, branch unclear):
			// never Clear, whatever apt offers. The ranking (proprank.KeysOf) does the same.
			a.Clear = false
		}
		if a.inferred > 0 {
			// the scanner has no fixed version: the target is what apt offers (store.applyInferredFixes)
			txt := "inferred fix, " + store.FixInferredText(a.inferred) + ": the target is the version apt offers, not a version from the scanner"
			if a.Note != "" {
				a.Note += "; "
			}
			a.Note += txt
		}
		if as.Note != "" {
			if a.Note != "" {
				a.Note += "; "
			}
			a.Note += as.Note
		}
		if o.Container != "" && store.IsContainerNoEffectPackage(name) {
			a.Action, a.Clear = ActionContainerKernel, false
			a.Note = store.ContainerKernelFixText + " (host is a container: " + o.Container + ")"
		} else if as.Action == ActionKernel && (o.InactiveKernels[store.KernelGroupKey(src[name], srcVer[name], name, a.Installed)] ||
			o.InactiveKernels[[2]string{name, a.Installed}]) {
			a.Note = "old kernel build, not the running one: the fix is to remove it (apt-get autoremove --purge) once the host runs the current kernel; " + a.Note
		}
		// A package without a known source is its own group, keyed by its name.
		key, s := name, src[name]
		if s != "" {
			key = s
		}
		g := groups[key]
		if g == nil {
			g = &Group{Source: s}
			groups[key] = g
			gorder = append(gorder, key)
		}
		g.Upgrades = append(g.Upgrades, a.Upgrade)
	}
	var plan Plan
	for _, k := range gorder {
		g := groups[k]
		sort.SliceStable(g.Upgrades, func(i, j int) bool { return g.Upgrades[i].Pkg < g.Upgrades[j].Pkg })
		plan.Groups = append(plan.Groups, *g)
	}
	sort.SliceStable(plan.Groups, func(i, j int) bool {
		return sevRank(plan.Groups[i].worst()) > sevRank(plan.Groups[j].worst())
	})

	var safe, hintPkgs, remove []string
	for _, g := range plan.Groups {
		for _, u := range g.Upgrades {
			if !rePkg.MatchString(u.Pkg) || !reVer.MatchString(u.Target) {
				plan.Skipped = append(plan.Skipped, u.Pkg)
				continue
			}
			switch u.Action {
			case ActionRemove:
				remove = append(remove, u.Pkg)
			case ActionContainerKernel:
				// the host kernel is patched on the host: no command, no reboot hint here
			case ActionKernel:
				hintPkgs = append(hintPkgs, u.Pkg)
			default:
				safe = append(safe, u.Pkg)
				hintPkgs = append(hintPkgs, u.Pkg)
			}
		}
	}
	if len(safe) > 0 {
		plan.Command = installCommand(o.Apt, commandNames(o.Apt, safe))
		if arch {
			plan.Command = archCommand
		}
	}
	plan.Hints = Hints(hintPkgs)
	if arch && len(safe) > 0 {
		plan.Hints = append([]Hint{{Text: archRollingText, Pkgs: safe, Disruption: DisruptNone, Command: archCommand}}, plan.Hints...)
	}
	if len(remove) > 0 {
		plan.Hints = append(plan.Hints, Hint{Text: removeText, Pkgs: remove, Disruption: DisruptNone,
			Command: "apt-get remove --simulate " + strings.Join(commandNames(o.Apt, remove), " ")})
	}
	return plan
}

// commandNames gives the package names of a command: a pending upgrade of a foreign architecture needs
// its "name:arch", else apt would pick the native package. Data that is not usable is not read.
func commandNames(apt *store.HostApt, pkgs []string) []string {
	if apt == nil || !apt.Usable {
		return pkgs
	}
	var out []string
	for _, p := range pkgs {
		names := []string{p}
		if f := apt.ForeignNames[p]; len(f) > 0 {
			names = f
		}
		for _, n := range names {
			if rePkg.MatchString(n) {
				out = append(out, n)
			}
		}
	}
	return out
}

func (g Group) worst() string {
	w := ""
	for _, u := range g.Upgrades {
		if sevRank(u.Severity) > sevRank(w) {
			w = u.Severity
		}
	}
	return w
}

func sevRank(s string) int {
	switch strings.ToUpper(s) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM":
		return 2
	case "LOW":
		return 1
	}
	return 0
}

// chooseTarget picks, from Trivy's FixedVersion (one version per branch,
// separated by ", "), the version to upgrade an installed package to.
// Candidates not newer than installed are ignored. Preference: the lowest
// candidate on the installed version's branch (same epoch and upstream
// version); else the only newer candidate; else, if unsure, the lowest newer
// one, with a note. If no candidate is newer, the lowest candidate is returned
// with a note (the finding is stale or the data odd; the admin should look).
//
// cmp is the version comparison of the package manager of the host (CompareDeb, CompareRpm, or
// pacver.Compare for Arch Linux targets, see compareFor).
func chooseTarget(cmp func(a, b string) int, installed, fixed string) (version, note string) {
	var cands []string
	for _, c := range strings.Split(fixed, ",") {
		if c = strings.TrimSpace(c); c != "" {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 {
		return "", ""
	}
	sort.SliceStable(cands, func(i, j int) bool { return cmp(cands[i], cands[j]) < 0 })
	var newer []string
	for _, c := range cands {
		if cmp(c, installed) > 0 {
			newer = append(newer, c)
		}
	}
	if len(newer) == 0 {
		return cands[0], "no listed fixed version is newer than the installed one; check manually"
	}
	if len(newer) == 1 {
		return newer[0], ""
	}
	ie, iu, _ := splitDeb(installed)
	for _, c := range newer {
		if e, u, _ := splitDeb(c); e == ie && u == iu {
			return c, ""
		}
	}
	return newer[0], "several fixed versions (" + strings.Join(newer, ", ") + "), branch unclear: lowest newer one chosen"
}

const (
	kernelABIText = "Reboot required (kernel ABI package): apt-get install --only-upgrade cannot reach the fixed version, because every kernel ABI is a separate package. " +
		"Install the current kernel through its metapackage (linux-image-generic, linux-image-amd64 or proxmox-default-kernel) or run apt-get update && apt-get full-upgrade, " +
		"reboot into it, then remove the old ABIs with apt-get autoremove --purge."
	removeText = "Other release line: the fixed version is in another package line than the installed one, so --only-upgrade does not reach it. " +
		"The command only simulates: check in its output that nothing needed goes with them, then remove them with apt-get remove --purge and apt-get autoremove --purge."
)

// hintRules is the one place that maps package names to follow-ups. A package
// that matches a rule marked first is not looked at by later rules.
var hintRules = []struct {
	re         *regexp.Regexp
	text       string
	disruption int
	first      bool
}{
	{reKernelABI, kernelABIText, DisruptReboot, true},
	// Arch Linux kernel packages (a package named exactly "linux" does not exist on Debian or Ubuntu).
	{regexp.MustCompile(`^linux(-lts|-zen|-hardened|-rt|-rt-lts)?$`), "Reboot required (new kernel).", DisruptReboot, false},
	// the kernel of an RPM host: kernel, kernel-core, kernel-modules..., kernel-default (SUSE), kernel-rt, kernel-uek
	{regexp.MustCompile(`^(linux-image-|proxmox-kernel-|pve-kernel-|kernel(-core|-default|-rt|-uek|-modules|-modules-core|-modules-extra)?$)`), "Reboot required (new kernel).", DisruptReboot, false},
	{regexp.MustCompile(`^(libc6$|openssl$|libssl|systemd|libsystemd|dbus|glibc$|glibc-common$|openssl-libs$|libopenssl)`), "Restart the services that use it, or reboot (running processes keep the old library).", DisruptRestart, false},
}

// Hints returns the follow-ups for the upgraded package names, one per rule
// that matched, each with the packages that triggered it.
func Hints(pkgs []string) []Hint {
	var out []Hint
	done := map[string]bool{}
	for _, r := range hintRules {
		var hit []string
		for _, p := range pkgs {
			if !done[p] && r.re.MatchString(p) {
				hit = append(hit, p)
				done[p] = r.first
			}
		}
		if len(hit) > 0 {
			out = append(out, Hint{Text: r.text, Pkgs: hit, Disruption: r.disruption})
		}
	}
	return out
}

// Disruption is the highest disruption level among the follow-ups of the
// upgraded package names (DisruptNone if no rule matches).
func Disruption(pkgs []string) int {
	d := DisruptNone
	for _, h := range Hints(pkgs) {
		d = max(d, h.Disruption)
	}
	return d
}

// Summary is the one-line fix summary without host data, e.g.
// "upgrade 3 packages: a, b, c". Kernel ABI packages are counted apart from
// the upgrades (that name rule needs no host data). The remove advice is not
// given: its name rules are for Debian, and without host data the package
// manager is not known. At most five names are listed. Use SummaryWith when
// the host's apt data is known.
func Summary(targets []store.ProposalTarget) string {
	return SummaryWith(targets, nil)
}

// SummaryWith is the one-line fix summary derived from the same assessment as
// the plan (BuildWith with o): packages to upgrade first, then kernel ABI
// packages (metapackage + reboot), obsolete packages to remove, and kernel
// packages without effect on a container host, e.g.
// "upgrade 3 packages: a, b, c; kernel: upgrade metapackage + reboot (2); remove 1 obsolete package: libssl1.1; 2 kernel packages without effect (container)".
// o == nil (no host data) gives Summary's text: kernel ABI packages apart,
// no remove advice. At most five names per list.
func SummaryWith(targets []store.ProposalTarget, o *Opts) string {
	seen := map[string]bool{}
	var names []string
	for _, t := range targets {
		if t.Pkg != "" && !seen[t.Pkg] {
			seen[t.Pkg] = true
			names = append(names, t.Pkg)
		}
	}
	if len(names) == 0 {
		return ""
	}
	noData := o == nil
	if noData {
		o = &Opts{}
	}
	action := map[string]string{}
	for _, g := range BuildWith(targets, nil, *o).Groups {
		for _, u := range g.Upgrades {
			action[u.Pkg] = u.Action
		}
	}
	var up, kern, rm, ctr []string
	for _, n := range names { // a package the plan does not list (no fixed version) stays an upgrade, as before
		switch action[n] {
		case ActionKernel:
			kern = append(kern, n)
		case ActionRemove:
			if noData { // Debian name rule; the host may use another package manager
				up = append(up, n)
				continue
			}
			rm = append(rm, n)
		case ActionContainerKernel:
			ctr = append(ctr, n)
		default:
			up = append(up, n)
		}
	}
	var parts []string
	if len(up) > 0 {
		parts = append(parts, "upgrade "+countList(up, "package", "packages"))
	}
	if len(kern) > 0 {
		parts = append(parts, fmt.Sprintf("kernel: upgrade metapackage + reboot (%d)", len(kern)))
	}
	if len(rm) > 0 {
		parts = append(parts, "remove "+countList(rm, "obsolete package", "obsolete packages"))
	}
	if len(ctr) > 0 {
		w := "kernel packages"
		if len(ctr) == 1 {
			w = "kernel package"
		}
		parts = append(parts, fmt.Sprintf("%d %s without effect (container)", len(ctr), w))
	}
	return strings.Join(parts, "; ")
}

func nameList(names []string) string {
	if len(names) > 5 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:5], ", "), len(names)-5)
	}
	return strings.Join(names, ", ")
}

func countList(names []string, one, many string) string {
	w := many
	if len(names) == 1 {
		w = one
	}
	return fmt.Sprintf("%d %s: %s", len(names), w, nameList(names))
}

// Manual is a fix outside apt (pypi, npm, ...).
type Manual struct {
	Ecosystem, Pkg, Installed, Path, Fixed string
	CVEs                                   int
}

// ManualFixes lists findings of non-apt ecosystems that have a fixed version,
// one entry per package and location.
func ManualFixes(fs []store.Finding) []Manual {
	type key struct{ eco, pkg, inst, path string }
	idx := map[key]int{}
	var out []Manual
	for _, f := range fs {
		if f.Ecosystem == "" || f.Ecosystem == store.EcoOS || f.Ecosystem == store.EcoGitHubRepo || f.FixedVersion == "" {
			continue
		}
		k := key{f.Ecosystem, f.Pkg, f.Installed, f.Path}
		if i, ok := idx[k]; ok {
			out[i].CVEs++
			if CompareDeb(f.FixedVersion, out[i].Fixed) > 0 && !strings.Contains(f.FixedVersion, ",") && !strings.Contains(out[i].Fixed, ",") {
				out[i].Fixed = f.FixedVersion
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, Manual{f.Ecosystem, f.Pkg, f.Installed, f.Path, f.FixedVersion, 1})
	}
	return out
}

// idSet counts distinct strings. A package has few CVEs, so a short slice
// replaces a map (a map per package costs about a kilobyte); it becomes a map
// when the set grows.
type idSet struct {
	few  []string
	many map[string]bool
}

func (s *idSet) add(id string) {
	if s.many != nil {
		s.many[id] = true
		return
	}
	for _, x := range s.few {
		if x == id {
			return
		}
	}
	if len(s.few) >= 16 {
		s.many = make(map[string]bool, 2*len(s.few))
		for _, x := range s.few {
			s.many[x] = true
		}
		s.many[id] = true
		s.few = nil
		return
	}
	s.few = append(s.few, id)
}

func (s *idSet) len() int {
	if s.many != nil {
		return len(s.many)
	}
	return len(s.few)
}
