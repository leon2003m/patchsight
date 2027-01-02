package projectrepo

// Reading of the lock files of a repository into language packages, the same form (ecosystem, name, version) as the
// language inventory of a host, so the vulnerability scan matches them the same way. A dependency that cannot be read
// as one exact version is a gap: the project is then not covered, never clean.

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"patchsight/internal/inventory"
)

var (
	reDepName = regexp.MustCompile(`^@?[A-Za-z0-9_][A-Za-z0-9._~/+-]{0,213}$`)
	reDepVer  = regexp.MustCompile(`^[vV]?[0-9][A-Za-z0-9.+_~!-]{0,63}$`)
	reReqPin  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[A-Za-z0-9._, -]*\])?\s*===?\s*([0-9][A-Za-z0-9.+_!-]*)\s*(?:;.*)?$`)
	reGemSpec = regexp.MustCompile(`^    ([A-Za-z0-9][A-Za-z0-9._-]*) \(([^)-]+)(?:-[^)]*)?\)$`)
	reGoLine  = regexp.MustCompile(`^go\s+1\.([0-9]+)`)
)

// parsed collects the dependencies and gaps of one lock file.
type parsed struct {
	deps []inventory.LangPackage
	bad  int  // dependencies without one exact version
	cut  bool // the dependency tree was deeper than what is walked
}

func (p *parsed) add(eco, name, version string) {
	if !reDepName.MatchString(name) || !reDepVer.MatchString(version) {
		p.bad++
		return
	}
	if eco == inventory.EcoPyPI {
		name = inventory.PyPIName(name)
	}
	p.deps = append(p.deps, inventory.LangPackage{Ecosystem: eco, Name: name, Version: version, Count: 1})
}

// manifest says which lock files satisfy a manifest. inherit: a lock file of a parent directory counts (workspaces).
type manifest struct {
	locks   []string
	inherit bool
}

var manifests = map[string]manifest{
	"package.json":   {[]string{"package-lock.json", "npm-shrinkwrap.json"}, true},
	"composer.json":  {[]string{"composer.lock"}, false},
	"Cargo.toml":     {[]string{"Cargo.lock"}, true},
	"Gemfile":        {[]string{"Gemfile.lock"}, false},
	"pyproject.toml": {[]string{"poetry.lock", "requirements.txt"}, false},
	"setup.py":       {[]string{"poetry.lock", "requirements.txt"}, false},
}

// unsupported are dependency files that are not read: their presence is always a gap.
var unsupported = []string{"yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "uv.lock", "Pipfile", "Pipfile.lock",
	"pom.xml", "build.gradle", "build.gradle.kts", "packages.lock.json", "packages.config", "mix.lock", "pubspec.lock"}

var lockNames = []string{"go.mod", "go.sum", "composer.lock", "package-lock.json", "npm-shrinkwrap.json", "requirements.txt",
	"poetry.lock", "Cargo.lock", "Gemfile.lock"}

// skippedDir reports whether a path is below a directory of third party or test files.
func skippedDir(p string) bool {
	segs := strings.Split(p, "/")
	for _, s := range segs[:len(segs)-1] {
		switch s {
		case "vendor", "node_modules", "testdata":
			return true
		}
	}
	return false
}

// selectFiles picks the lock files to read from the file list of a commit and names what stays unread.
func selectFiles(files []string) (read, gaps []string) {
	have := map[string]bool{}
	for _, f := range files {
		if !skippedDir(f) {
			have[f] = true
		}
	}
	names := make([]string, 0, len(have))
	for f := range have {
		names = append(names, f)
	}
	slices.Sort(names)
	for _, f := range names {
		dir, base := path.Split(f)
		switch {
		case slices.Contains(lockNames, base):
			// requirements.txt is not read next to a poetry.lock, which is the exact list
			if base == "requirements.txt" && have[dir+"poetry.lock"] {
				continue
			}
			read = append(read, f)
		case slices.Contains(unsupported, base):
			gaps = append(gaps, f+" is not supported")
		}
		if m, ok := manifests[base]; ok {
			found := false
			for d := dir; ; {
				for _, l := range m.locks {
					found = found || have[d+l]
				}
				if found || !m.inherit || d == "" {
					break
				}
				d, _ = path.Split(strings.TrimSuffix(d, "/"))
			}
			if !found {
				gaps = append(gaps, f+" has no lock file ("+strings.Join(m.locks, " or ")+")")
			}
		}
	}
	return read, gaps
}

// parseLock reads one lock file. others holds the contents of the other lock files by path (go.mod and go.sum
// belong together).
func parseLock(file string, content map[string][]byte) (parsed, []string, error) {
	var p parsed
	var gaps []string
	dir, base := path.Split(file)
	data := content[file]
	var err error
	switch base {
	case "go.mod":
		old, local := parseGoMod(&p, data)
		if old {
			// before go 1.17 go.mod does not list the indirect dependencies
			p = parsed{}
			if _, ok := content[dir+"go.sum"]; !ok {
				parseGoMod(&p, data)
				gaps = append(gaps, file+" is older than go 1.17 and there is no go.sum: indirect dependencies are missing")
			}
		}
		if local > 0 {
			gaps = append(gaps, fmt.Sprintf("%s replaces %d modules with a local directory", file, local))
		}
	case "go.sum":
		if mod, ok := content[dir+"go.mod"]; ok {
			var tmp parsed
			if old, _ := parseGoMod(&tmp, mod); !old {
				return p, nil, nil // go.mod is the exact list
			}
		}
		parseGoSum(&p, data)
	case "composer.lock":
		err = parseComposer(&p, data)
	case "package-lock.json", "npm-shrinkwrap.json":
		err = parseNPM(&p, data)
	case "requirements.txt":
		parseRequirements(&p, data)
	case "poetry.lock":
		err = parseTOMLLock(&p, data, inventory.EcoPyPI, false)
	case "Cargo.lock":
		err = parseTOMLLock(&p, data, inventory.EcoCargo, true)
	case "Gemfile.lock":
		err = parseGemfile(&p, data)
	}
	if err != nil {
		return p, nil, errors.New(file + " could not be read as a lock file")
	}
	if p.cut {
		gaps = append(gaps, "the dependency tree in "+file+" is deeper than "+strconv.Itoa(maxNPMDepth)+" levels, the rest is not matched")
	}
	if p.bad > 0 {
		gaps = append(gaps, strconv.Itoa(p.bad)+" dependencies in "+file+" have no exact version")
	}
	for i := range p.deps {
		p.deps[i].Path = file
	}
	return p, gaps, nil
}

func lines(data []byte) []string {
	return strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
}

// parseGoMod adds the required modules, with replace applied. old says the go version is before 1.17; local counts
// the modules replaced by a directory.
func parseGoMod(p *parsed, data []byte) (old bool, local int) {
	old = true
	type mod struct{ path, ver string }
	var req []mod
	repl := map[string]mod{} // "path" or "path version" -> replacement
	block := ""
	for _, l := range lines(data) {
		l, _, _ = strings.Cut(l, "//")
		l = strings.TrimSpace(l)
		if m := reGoLine.FindStringSubmatch(l); m != nil {
			n, _ := strconv.Atoi(m[1])
			old = n < 17
			continue
		}
		if l == "" {
			continue
		}
		verb, rest := block, l
		switch {
		case block != "" && l == ")":
			block = ""
			continue
		case block == "":
			// a tab, a space or the bracket of a block can follow the verb
			verb, rest = l, ""
			if i := strings.IndexAny(l, " \t("); i >= 0 {
				verb, rest = l[:i], strings.TrimSpace(l[i:])
			}
			if rest == "(" {
				block = verb
				continue
			}
		}
		f := strings.Fields(strings.ReplaceAll(rest, `"`, ""))
		switch verb {
		case "require":
			if len(f) < 2 {
				p.bad++
				continue
			}
			req = append(req, mod{f[0], f[1]})
		case "replace":
			i := slices.Index(f, "=>")
			if i < 1 || i+1 >= len(f) {
				continue
			}
			to := mod{path: f[i+1]}
			if i+2 < len(f) {
				to.ver = f[i+2]
			}
			repl[strings.Join(f[:i], " ")] = to
		}
	}
	for _, m := range req {
		to, ok := repl[m.path+" "+m.ver]
		if !ok {
			to, ok = repl[m.path]
		}
		if ok {
			if to.ver == "" {
				local++
				continue
			}
			m = to
		}
		p.add(inventory.EcoGolang, m.path, m.ver)
	}
	return old, local
}

func parseGoSum(p *parsed, data []byte) {
	for _, l := range lines(data) {
		if f := strings.Fields(l); len(f) == 3 && !strings.HasSuffix(f[1], "/go.mod") {
			p.add(inventory.EcoGolang, f[0], f[1])
		}
	}
}

func parseComposer(p *parsed, data []byte) error {
	type pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var in struct {
		Packages *[]pkg `json:"packages"`
		Dev      []pkg  `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if in.Packages == nil {
		return errors.New("no packages")
	}
	for _, k := range append(*in.Packages, in.Dev...) {
		p.add(inventory.EcoComposer, strings.ToLower(k.Name), k.Version)
	}
	return nil
}

// maxNPMDepth bounds the walk of the nested dependencies of a version 1 npm lock file.
const maxNPMDepth = 50

type npmDep struct {
	Version      string            `json:"version"`
	Dependencies map[string]npmDep `json:"dependencies"`
}

func parseNPM(p *parsed, data []byte) error {
	var in struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	if in.LockfileVersion < 1 {
		return errors.New("no lockfileVersion")
	}
	// From version 2 on, "packages" is the complete list (it holds the project itself at least). Without any list
	// the file says nothing, which is not the same as no dependencies.
	if in.LockfileVersion >= 2 && len(in.Packages) == 0 {
		return errors.New("no packages")
	}
	if in.Packages == nil && in.Dependencies == nil {
		return errors.New("no dependencies")
	}
	if in.Packages != nil {
		for key, k := range in.Packages {
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 || k.Link { // the project itself and its workspaces
				continue
			}
			name := k.Name
			if name == "" {
				name = key[i+len("node_modules/"):]
			}
			p.add(inventory.EcoNPM, name, k.Version)
		}
		return nil
	}
	var walk func(name string, d npmDep, depth int)
	walk = func(name string, d npmDep, depth int) {
		p.add(inventory.EcoNPM, name, d.Version) // an alias or URL version is not exact: counted as a gap
		if depth >= maxNPMDepth {
			p.cut = p.cut || len(d.Dependencies) > 0
			return
		}
		for n, c := range d.Dependencies {
			walk(n, c, depth+1)
		}
	}
	for n, raw := range in.Dependencies {
		var d npmDep
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		walk(n, d, 0)
	}
	return nil
}

func parseRequirements(p *parsed, data []byte) {
	for _, l := range lines(data) {
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		if i := strings.Index(l, " --hash"); i >= 0 {
			l = l[:i]
		}
		l = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(l), `\`))
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "--hash") || strings.HasPrefix(l, "--index-url") ||
			strings.HasPrefix(l, "--extra-index-url") {
			continue
		}
		if m := reReqPin.FindStringSubmatch(l); m != nil {
			p.add(inventory.EcoPyPI, m[1], m[2])
			continue
		}
		p.bad++ // not pinned, an include, a URL or a local path
	}
}

// parseTOMLLock reads poetry.lock and Cargo.lock. needSource skips the packages without a source (the crates of the
// project itself). An empty or cut-off file is an error (a gap), never a project without dependencies: every package
// needs a name and a version, a Cargo.lock lists at least the crate of the project itself and a registry crate has its
// checksum, a poetry.lock ends with its [metadata] table.
func parseTOMLLock(p *parsed, data []byte, eco string, needSource bool) error {
	var in struct {
		Package []struct {
			Name     string `toml:"name"`
			Version  string `toml:"version"`
			Source   any    `toml:"source"`
			Checksum string `toml:"checksum"`
		} `toml:"package"`
		Metadata map[string]any `toml:"metadata"`
	}
	if _, err := toml.Decode(string(data), &in); err != nil {
		return err
	}
	if needSource {
		if len(in.Package) == 0 {
			return errors.New("no packages")
		}
	} else if _, ok := in.Metadata["content-hash"]; !ok {
		if _, ok = in.Metadata["lock-version"]; !ok {
			return errors.New("no metadata table: the file is cut off or empty")
		}
	}
	for _, k := range in.Package {
		if k.Name == "" || k.Version == "" {
			return errors.New("package without name or version")
		}
		if src, _ := k.Source.(string); needSource && strings.HasPrefix(src, "registry+") && k.Checksum == "" && in.Metadata == nil {
			return errors.New("registry package without checksum: the file is cut off")
		}
		if needSource && k.Source == nil {
			continue
		}
		p.add(eco, k.Name, k.Version)
	}
	return nil
}

// parseGemfile reads Gemfile.lock. A file without its DEPENDENCIES section, or cut off inside BUNDLED WITH, is
// empty or incomplete: an error (a gap), never a project without gems.
func parseGemfile(p *parsed, data []byte) error {
	section, remote := "", ""
	deps, bundled, bundledVer := false, false, false
	for _, l := range lines(data) {
		if l != "" && l[0] != ' ' {
			section, remote = l, ""
			deps = deps || section == "DEPENDENCIES"
			bundled = bundled || section == "BUNDLED WITH"
			continue
		}
		if section == "BUNDLED WITH" && strings.TrimSpace(l) != "" {
			bundledVer = true
		}
		if r, ok := strings.CutPrefix(l, "  remote: "); ok {
			remote = r
			continue
		}
		m := reGemSpec.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		switch section {
		case "GEM":
			p.add(inventory.EcoGem, m[1], m[2])
		case "GIT":
			p.bad++
		case "PATH":
			if remote != "." { // "." is the gem of the project itself
				p.bad++
			}
		}
	}
	if !deps || (bundled && !bundledVer) {
		return errors.New("no DEPENDENCIES section or cut off at BUNDLED WITH")
	}
	return nil
}
