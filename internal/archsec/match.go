package archsec

import (
	"sort"
	"strings"

	"patchsight/internal/inventory"
	"patchsight/internal/pacver"
	"patchsight/internal/store"
)

// Status words of the tracker (compared without case).
const (
	statusNotAffected = "not affected"
	statusUnknown     = "unknown"
	statusTesting     = "testing"
)

// trackerURL is the start of the page of a group.
const trackerURL = store.ArchTrackerPrefix

// Match returns the findings of the installed packages. byPkg is the tracker data by package
// name (store.ArchTracker). A package is affected by a group when:
//
//   - the group names a fixed version and the installed version is older (pacman rules). There is
//     no lower bound: Arch ships one version, so an older one is as vulnerable;
//   - the group has no fixed version and its status is not "Not affected": nothing fixes it yet.
//     The finding has no fixed version (no fix available), it still counts.
//
// A group with status "Not affected" never matches. A group with status "Unknown" (not judged
// yet) matches only with a fixed version: a false alarm is better than a missed vulnerability.
// A group in "Testing" has its fix only in the testing repository: the finding stays and says
// that no fix is available for a stable host.
//
// One finding per package, installed version and CVE. When several groups name the same CVE for
// a package, the one with no fix wins, else the one with the newest fixed version (the host
// needs that one). A group without CVE ids gives one finding named by its AVG id.
func Match(pkgs []inventory.Package, byPkg map[string][]store.ArchEntry) []store.Finding {
	type key struct{ pkg, ver, id string }
	idx := map[key]int{}
	var out []store.Finding
	for _, p := range pkgs {
		for _, e := range byPkg[p.Name] {
			fixed, affected := affects(p.Version, e)
			if !affected {
				continue
			}
			for _, id := range ids(e) {
				f := finding(p, e, id, fixed)
				k := key{p.Name, p.Version, id}
				i, dup := idx[k]
				if !dup {
					idx[k] = len(out)
					out = append(out, f)
					continue
				}
				if better(f, out[i]) {
					out[i] = f
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Pkg != b.Pkg {
			return a.Pkg < b.Pkg
		}
		return a.VulnID < b.VulnID
	})
	return out
}

// affects reports whether the installed version is affected by the group and, if so, the fixed
// version a stable host can install ("" = none).
func affects(installed string, e store.ArchEntry) (fixed string, affected bool) {
	status := strings.ToLower(e.Status)
	switch status {
	case statusNotAffected:
		return "", false
	case statusUnknown:
		if e.Fixed == "" {
			return "", false
		}
	}
	if e.Fixed == "" {
		return "", true
	}
	if pacver.Compare(installed, e.Fixed) >= 0 {
		return "", false
	}
	if status == statusTesting {
		return "", true
	}
	return e.Fixed, true
}

// better reports whether finding a replaces b for the same package, version and CVE.
func better(a, b store.Finding) bool {
	if b.FixedVersion == "" {
		return false
	}
	if a.FixedVersion == "" {
		return true
	}
	return pacver.Compare(a.FixedVersion, b.FixedVersion) > 0
}

func ids(e store.ArchEntry) []string {
	if len(e.Issues) == 0 {
		return []string{e.AVG}
	}
	return e.Issues
}

func finding(p inventory.Package, e store.ArchEntry, id, fixed string) store.Finding {
	status := "affected"
	if fixed != "" {
		status = "fixed"
	}
	title := e.AVG
	if e.Kind != "" {
		title = e.Kind + " (" + e.AVG + ")"
	}
	if strings.EqualFold(e.Status, statusTesting) {
		title += ", the fix is only in the testing repository"
	}
	return store.Finding{
		Ecosystem: store.EcoDeb, // the OS package ecosystem: fix proposals, ranking and the UI treat it alike
		Pkg:       p.Name, Installed: p.Version, VulnID: id,
		Severity: e.Severity, FixedVersion: fixed, Status: status,
		Title: title, URL: trackerURL + e.AVG,
		SourceName: p.Name, SourceVersion: p.Version,
		Impact: impactOf(e.Kind),
	}
}

// impactOf maps the issue type of the tracker to the impact classes of PatchSight ("" = unknown).
func impactOf(kind string) string {
	switch strings.ToLower(kind) {
	case "arbitrary code execution", "arbitrary command execution":
		return "code-exec"
	case "denial of service":
		return "dos"
	case "information disclosure":
		return "info-leak"
	case "privilege escalation":
		return "privesc"
	case "authentication bypass":
		return "auth-bypass"
	case "multiple issues", "unknown", "":
		return ""
	}
	return "other"
}
