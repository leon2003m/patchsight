package inventory

import (
	"regexp"
	"strconv"
	"strings"
)

// MaxSandboxedRows bounds the patchsight.sandboxed item (the agent script emits at most 2000 rows).
const MaxSandboxedRows = 2000

// MaxSandboxedUnreadable bounds the "@unreadable" count (one per home directory and search directory).
const MaxSandboxedUnreadable = 100000

// Kinds of sandboxed software.
const (
	SandboxSnap     = "snap"
	SandboxFlatpak  = "flatpak"
	SandboxAppImage = "appimage"
)

var (
	// A snap name is lower case; a flatpak name is a reverse-DNS application ID; an AppImage name is a file name
	// without its suffix.
	reSandboxName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+ ()-]{0,199}$`)
	reSandboxVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~:!-]{0,63}$`)
	reSandboxOrigin  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/+:@-]{0,63}$`)
	reSandboxPath    = regexp.MustCompile(`^/[A-Za-z0-9._+/@ ()-]*$`)
)

// maxSandboxedPath is the longest accepted path of a sandboxed row.
const maxSandboxedPath = 1024

// SandboxedApp is one snap, flatpak application or AppImage file found on a host. Version and Origin are ""
// when the host does not know them (an AppImage has neither); Path is "" when unknown. None of these is a
// reliable product identity: the row is never matched to a CVE by name alone, so it counts as not covered.
type SandboxedApp struct {
	Kind, Name, Version, Origin, Path string
}

// SandboxedScan is the parsed patchsight.sandboxed item. Truncated says the list may be incomplete (the host
// cut it at its cap, or a search timed out, or an old agent could not read a directory). Unreadable is the number
// of directories the agent could not read (AppImage files there are not checked): not truncated, but not covered.
type SandboxedScan struct {
	Truncated  bool
	Unreadable int
	Apps       []SandboxedApp
	Rejected   int
}

// ParseSandboxed parses the patchsight.sandboxed item: header, "@truncated\t0|1", an optional
// "@unreadable\t<count>", then one row per
// application (kind, name, version, origin, path).
func ParseSandboxed(s string) (SandboxedScan, error) {
	var sc SandboxedScan
	s, err := decode(s)
	if err != nil {
		return sc, err
	}
	parts := strings.SplitN(strings.TrimSuffix(s, "\n"), "\n", 3)
	if len(parts) < 2 || parts[0] != "#pw-v1 sandboxed" {
		return sc, ErrBadHeader
	}
	switch parts[1] {
	case "@truncated\t0":
	case "@truncated\t1":
		sc.Truncated = true
	default:
		return sc, ErrBadHeader
	}
	body := parts[0]
	if len(parts) == 3 {
		rest := parts[2]
		if after, ok := strings.CutPrefix(rest, "@unreadable\t"); ok {
			line, more, _ := strings.Cut(after, "\n")
			n, err := strconv.Atoi(line)
			if err != nil || n < 1 || n > MaxSandboxedUnreadable || line != strconv.Itoa(n) {
				return SandboxedScan{}, ErrBadHeader
			}
			sc.Unreadable = n
			rest = more
		}
		body += "\n" + rest
	}
	r, err := parse(body, "sandboxed", 5, func(f []string) (SandboxedApp, bool) {
		a := SandboxedApp{f[0], f[1], f[2], f[3], f[4]}
		ok := (a.Kind == SandboxSnap || a.Kind == SandboxFlatpak || a.Kind == SandboxAppImage) &&
			len(a.Name) <= MaxFieldBytes && reSandboxName.MatchString(a.Name) &&
			(a.Version == "" || reSandboxVersion.MatchString(a.Version)) &&
			(a.Origin == "" || reSandboxOrigin.MatchString(a.Origin)) &&
			(a.Path == "" || (len(a.Path) <= maxSandboxedPath && reSandboxPath.MatchString(a.Path)))
		return a, ok
	})
	if err != nil {
		return SandboxedScan{}, err
	}
	if len(r.Items)+r.Rejected > MaxSandboxedRows {
		return SandboxedScan{}, ErrTooManyRows
	}
	// The same application listed twice (a flatpak in the system and the user installation) is one row.
	seen := map[SandboxedApp]bool{}
	for _, a := range r.Items {
		if !seen[a] {
			seen[a] = true
			sc.Apps = append(sc.Apps, a)
		}
	}
	sc.Rejected = r.Rejected
	return sc, nil
}
