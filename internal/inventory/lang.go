package inventory

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxLangRows bounds the patchsight.lang item (the agent script emits at most 5000 package rows
// and at most MaxPlugins plugin rows).
const MaxLangRows = 7000

// MaxPlugins is the most plugin rows a host may report. The scanner cuts at this number
// and marks the list as truncated.
const MaxPlugins = 2000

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
	// EcoCargo, EcoGolang and EcoMaven come from lockfiles and build files
	// (Cargo.lock, go.mod, pom.xml, gradle.lockfile) and from Maven metadata
	// inside jar files. The names are the OSV ecosystem names (crates.io, Go,
	// Maven) in the spelling of the purl type. Go module paths and Maven
	// "group:artifact" names are kept as the build tool writes them.
	EcoCargo  = "cargo"
	EcoGolang = "golang"
	EcoMaven  = "maven"
)

// UnparsedName is the name of the marker row the host scanner writes when a
// lockfile (or a jar) of a lockfile ecosystem could not be read or is not a
// complete list. The row has the version VersionUnknown, is never CVE-matched
// and counts as not covered: a file that was not read is never "clean".
const UnparsedName = "unparsed-lockfile"

// EcoPlugin is the row type of a plugin, theme or module of a web application (WordPress,
// Drupal, ...). The name of such a row is "<app>/<kind>/<slug>". These rows are not language
// packages: ParseLang puts them in LangScan.Plugins, never in LangScan.Packages.
const EcoPlugin = "plugin"

// VersionUnknown is the version of a detected composer application without a
// usable version (dev/branch string, placeholder). Such a row is never
// CVE-matched and counts as not covered.
const VersionUnknown = "unknown"

var (
	rePyName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,213}$`)
	reNpmName = regexp.MustCompile(`^(@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	// composer: lowercase vendor/name
	reComposerName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99}$`)
	// cargo crate names
	reCargoName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)
	// Go module paths (case is significant) and Maven group:artifact
	reGoName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/-]{0,213}$`)
	reMavenName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}:[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	reLangVer   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~!-]{0,63}$`)
	reCount     = regexp.MustCompile(`^[1-9][0-9]{0,6}$`)
	// Lang paths may be long: pnpm stores packages under
	// node_modules/.pnpm/<name>@<version>_<peers>/node_modules/<name>/.
	// The length is checked apart (maxLangPath, not MaxFieldBytes): Go caps repeat counts at 1000.
	reLangPath = regexp.MustCompile(`^/[A-Za-z0-9._+/@-]*$`)
)

// plugin: <app>/<kind>/<slug>, for example wordpress/plugin/akismet
var rePluginName = regexp.MustCompile(`^([a-z][a-z0-9-]{1,31})/([a-z]{3,16})/([A-Za-z0-9][A-Za-z0-9._-]{0,99})$`)

// LangPackage is one Python, npm, composer, cargo, golang or maven package found on a host, deduplicated by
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
	// Plugins are the plugins, themes and modules of web applications found by the
	// scanner (metadata only). They have no advisory source: never covered.
	Plugins  []AppPlugin
	Rejected int
	// Unreadable: directories or files the host scanner could not read ("@unreadable <path>"
	// lines after the header). Not scanned, never clean.
	Unreadable []string
}

// AppPlugin is one plugin, theme or module of a web application found on a host, deduplicated by
// (App, Kind, Slug, Version). Path is one example location, Count the number of locations.
// Version is VersionUnknown when the metadata has no usable version.
type AppPlugin struct {
	App, Kind, Slug, Version, Path string
	Count                          int
}

// Matchable reports whether the plugin has a version an advisory source can be asked about.
func (p AppPlugin) Matchable() bool { return p.Version != VersionUnknown }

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
		var rows []string
		for _, line := range strings.Split(parts[3], "\n") {
			if p, ok := strings.CutPrefix(line, "@unreadable "); ok {
				if len(l.Unreadable) < MaxUnreadable && len(p) <= maxLangPath && reLangPath.MatchString(p) {
					l.Unreadable = append(l.Unreadable, p)
				} else {
					l.Truncated = true // a marker that is too many or invalid: part of the gap list is lost
				}
				continue
			}
			rows = append(rows, line)
		}
		body += "\n" + strings.Join(rows, "\n")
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
		case EcoPlugin:
			name = rePluginName
		case EcoCargo:
			name = reCargoName
		case EcoGolang:
			name = reGoName
		case EcoMaven:
			name = reMavenName
		}
		n, cerr := strconv.Atoi(f[4])
		ver := match(reLangVer, f[2])
		if f[0] == EcoComposer {
			ver = f[2] == VersionUnknown || composerVersion(f[2])
		}
		if f[0] == EcoPlugin {
			ver = f[2] == VersionUnknown || match(reLangVer, f[2])
		}
		if lockfileEco(f[0]) && f[1] == UnparsedName {
			// the "not scanned" marker: the only row with this name, never matchable
			name, ver = reUnparsed, f[2] == VersionUnknown
		}
		ok := name != nil && match(name, f[1]) && ver && (f[1] != UnparsedName || lockfileEco(f[0])) &&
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
	l.Rejected = r.Rejected
	for _, p := range r.Items {
		if p.Ecosystem != EcoPlugin {
			l.Packages = append(l.Packages, p)
			continue
		}
		if len(l.Plugins) >= MaxPlugins { // the scanner cuts at the same number; more is a sign of a broken host
			l.Truncated = true
			continue
		}
		m := rePluginName.FindStringSubmatch(p.Name)
		l.Plugins = append(l.Plugins, AppPlugin{App: m[1], Kind: m[2], Slug: m[3], Version: p.Version, Path: p.Path, Count: p.Count})
	}
	return l, nil
}

var reUnparsed = regexp.MustCompile(`^` + UnparsedName + `$`)

// lockfileEco reports whether eco is one of the ecosystems read from lockfiles.
func lockfileEco(eco string) bool { return eco == EcoCargo || eco == EcoGolang || eco == EcoMaven }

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

// IsUnparsed reports whether the row is the "not scanned" marker of a lockfile
// ecosystem: a lockfile, pom.xml or jar the host scanner could not read or that
// is not a complete package list. It counts as not covered.
func (p LangPackage) IsUnparsed() bool {
	return lockfileEco(p.Ecosystem) && p.Name == UnparsedName && p.Version == VersionUnknown
}

// Matchable reports whether the package has a version a vulnerability DB can
// be asked about.
func (p LangPackage) Matchable() bool { return p.Version != VersionUnknown }
