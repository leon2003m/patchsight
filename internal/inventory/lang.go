package inventory

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxLangRows bounds the patchsight.lang item (the agent script emits at most 5000).
const MaxLangRows = 5000

// maxLangPath is the longest accepted package path of a lang row.
const maxLangPath = 1024

// Ecosystems of language packages.
const (
	EcoPyPI = "pypi"
	EcoNPM  = "npm"
	// EcoComposer covers PHP applications and their bundled libraries
	// (vendor/composer metadata). An application whose version cannot be
	// determined is listed with VersionUnknown: detected, but not matchable.
	EcoComposer = "composer"
)

// VersionUnknown is the version of a detected composer application without a
// usable version (dev/branch string, placeholder). Such a row is never
// CVE-matched and counts as not covered.
const VersionUnknown = "unknown"

var (
	rePyName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,213}$`)
	reNpmName = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	// composer: lowercase vendor/name
	reComposerName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99}$`)
	reLangVer      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~!-]{0,63}$`)
	reCount        = regexp.MustCompile(`^[1-9][0-9]{0,6}$`)
	// Lang paths may be long: pnpm stores packages under
	// node_modules/.pnpm/<name>@<version>_<peers>/node_modules/<name>/.
	// The length is checked apart (maxLangPath, not MaxFieldBytes): Go caps repeat counts at 1000.
	reLangPath = regexp.MustCompile(`^/[A-Za-z0-9._+/@-]*$`)
)

// LangPackage is one Python, npm or composer package found on a host, deduplicated by
// (Ecosystem, Name, Version, role: application or library). Path is one example location, Count the number
// of locations.
type LangPackage struct {
	Ecosystem, Name, Version, Path string
	Count                          int
}

// LangScan is the parsed patchsight.lang item. GeneratedAt is the time the
// host's scanner finished; Truncated says the host cut the list at its cap.
type LangScan struct {
	GeneratedAt time.Time
	Truncated   bool
	Packages    []LangPackage
	Rejected    int
}

// ParseLang parses the patchsight.lang item: header, "@generated\t<RFC3339>",
// "@truncated\t0|1", then one row per package.
func ParseLang(s string) (LangScan, error) {
	var l LangScan
	s, err := decode(s)
	if err != nil {
		return l, err
	}
	parts := strings.SplitN(strings.TrimSuffix(s, "\n"), "\n", 4)
	if len(parts) < 3 || parts[0] != "#pw-v1 lang" {
		return l, ErrBadHeader
	}
	ts, ok := strings.CutPrefix(parts[1], "@generated\t")
	if !ok || len(ts) > 40 {
		return l, ErrBadHeader
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return l, ErrBadHeader
	}
	l.GeneratedAt = t.UTC()
	switch parts[2] {
	case "@truncated\t0":
	case "@truncated\t1":
		l.Truncated = true
	default:
		return l, ErrBadHeader
	}
	body := parts[0]
	if len(parts) == 4 {
		body += "\n" + parts[3]
	}
	seen := map[[4]string]bool{}
	r, err := parse(body, "lang", 5, func(f []string) (LangPackage, bool) {
		var name *regexp.Regexp
		switch f[0] {
		case EcoPyPI:
			name = rePyName
		case EcoNPM:
			name = reNpmName
		case EcoComposer:
			name = reComposerName
		}
		n, cerr := strconv.Atoi(f[4])
		ver := match(reLangVer, f[2])
		if f[0] == EcoComposer {
			ver = f[2] == VersionUnknown || composerVersion(f[2])
		}
		ok := name != nil && match(name, f[1]) && ver &&
			len(f[3]) <= maxLangPath && reLangPath.MatchString(f[3]) && match(reCount, f[4]) && cerr == nil
		p := LangPackage{f[0], f[1], f[2], f[3], n}
		// The application and a library of the same name and version are
		// separate rows (the scanner keeps them apart), so the role is part of the key.
		k := [4]string{f[0], f[1], f[2], strconv.FormatBool(p.IsApp())}
		if ok && seen[k] {
			ok = false
		}
		seen[k] = seen[k] || ok // only a valid row claims its key
		return p, ok
	})
	if err != nil {
		return l, err
	}
	if len(r.Items)+r.Rejected > MaxLangRows {
		return LangScan{}, ErrTooManyRows
	}
	l.Packages, l.Rejected = r.Items, r.Rejected
	return l, nil
}

var reComposerVer = regexp.MustCompile(`^[0-9][A-Za-z0-9.+_-]{0,63}$`)

// composerVersion accepts a release version: it starts with a digit, and
// branch/dev strings and Composer's "no-version-set" placeholder are not
// versions.
func composerVersion(v string) bool {
	l := strings.ToLower(v)
	return reComposerVer.MatchString(v) && !strings.Contains(l, "dev") && !strings.Contains(l, "no-version-set")
}

// appMetadata is the file the host scanner reads the composer root package
// (the application itself) from. Libraries come from installed.json.
const appMetadata = "/vendor/composer/installed.php"

// IsApp reports whether the row is a detected PHP application (composer root
// package). The role comes from the metadata file the scanner read it from,
// which is the path of the row, never from the package name.
func (p LangPackage) IsApp() bool {
	return p.Ecosystem == EcoComposer && strings.HasSuffix(p.Path, appMetadata)
}

// Matchable reports whether the package has a version a vulnerability DB can
// be asked about.
func (p LangPackage) Matchable() bool { return p.Version != VersionUnknown }
