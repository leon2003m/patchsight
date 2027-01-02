// Package knownrepo is the list of well-known third-party package repositories (Docker, Grafana,
// PostgreSQL PGDG, Zabbix, ...). A package whose source matches an entry gets the label
// "known source: <name>, tracked". The label says which vendor repository the package comes from.
// It does NOT make the package covered or clean: the CVE scan still does not cover third-party
// repositories, and a source that is not in the list stays "unknown source, not covered".
package knownrepo

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
)

//go:embed known_repos.toml
var defaultData []byte

// Limits of one list.
const (
	MaxSources = 200
	maxItems   = 100
	maxLen     = 200
	maxFile    = 1 << 20
)

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,47}$`)

// Source is one known repository.
type Source struct {
	ID        string   `toml:"id"`
	Name      string   `toml:"name"`
	Origins   []string `toml:"origins"`
	Labels    []string `toml:"labels"`
	RepoHosts []string `toml:"repo_hosts"`
	Packages  []string `toml:"packages"`
	Advisory  string   `toml:"advisory"`
	// CPE maps packages of the repository to NVD products (used with [inventory] third_party_match).
	CPE []CPEMap `toml:"cpe"`
	// Disabled (local file only) removes the entry with this id from the list.
	Disabled bool `toml:"disabled"`
}

// Label is the text shown with a package or source that matches.
func (s *Source) Label() string { return "known source: " + s.Name + ", tracked" }

// CPEMap says which NVD products a package of a known source is.
type CPEMap struct {
	// Packages are exact names (without case). "#" stands for one or more digits ("postgresql-#").
	Packages []string `toml:"packages"`
	// Products are NVD CPE names "vendor:product" (part "a").
	Products []string `toml:"products"`
	// Partial, when set, says what the package contains that these products do not describe. The findings
	// are still made, but the package stays "not covered".
	Partial string `toml:"partial"`
}

var productRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,62}:[a-z0-9][a-z0-9_.-]{0,62}$`)

// Mapping returns the CPE mapping of the package name, or nil.
func (s *Source) Mapping(name string) *CPEMap {
	n := strings.ToLower(name)
	for i := range s.CPE {
		for _, p := range s.CPE[i].Packages {
			if digitPattern(strings.ToLower(p), n) {
				return &s.CPE[i]
			}
		}
	}
	return nil
}

// digitPattern reports whether name is pat, where each "#" of pat stands for one or more digits.
func digitPattern(pat, name string) bool {
	for {
		i := strings.IndexByte(pat, '#')
		if i < 0 {
			return pat == name
		}
		if !strings.HasPrefix(name, pat[:i]) {
			return false
		}
		name, pat = name[i:], pat[i+1:]
		n := 0
		for n < len(name) && name[n] >= '0' && name[n] <= '9' {
			n++
		}
		if n == 0 {
			return false
		}
		name = name[n:]
	}
}

type file struct {
	Source []Source `toml:"source"`
}

// Set is a compiled list. The nil Set matches nothing.
type Set struct {
	sources []Source
	byHost  [][]string // normalised repo_hosts per source
}

// Default returns the list built into the binary.
func Default() *Set {
	s, err := Build(nil)
	if err != nil {
		panic("knownrepo: built-in list: " + err.Error())
	}
	return s
}

// Load returns the built-in list changed by the local file at path. An entry of the file
// with the id of a built-in entry replaces it; "disabled = true" removes it; other entries are added.
// An empty path gives the built-in list.
func Load(path string) (*Set, error) {
	if path == "" {
		return Build(nil)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("known_repos: %w", err)
	}
	if fi.Size() > maxFile {
		return nil, fmt.Errorf("known_repos: %s is larger than %d bytes", path, maxFile)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator's config
	if err != nil {
		return nil, fmt.Errorf("known_repos: %w", err)
	}
	var f file
	md, err := toml.Decode(string(b), &f)
	if err != nil {
		return nil, fmt.Errorf("known_repos: %s: %w", path, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("known_repos: %s: unknown key %s", path, u[0])
	}
	return Build(f.Source)
}

// Build merges extra over the built-in list (see Load) and validates the result.
func Build(extra []Source) (*Set, error) {
	var def file
	if err := toml.Unmarshal(defaultData, &def); err != nil {
		return nil, err
	}
	list := def.Source
	for _, e := range extra {
		if !idRe.MatchString(e.ID) {
			return nil, fmt.Errorf("known_repos: id %q must be 1-48 characters of a-z, 0-9 and -", e.ID)
		}
		replaced := false
		for i := range list {
			if list[i].ID == e.ID {
				if e.Disabled {
					list = append(list[:i], list[i+1:]...)
				} else {
					list[i] = e
				}
				replaced = true
				break
			}
		}
		if !replaced && !e.Disabled {
			list = append(list, e)
		}
	}
	if len(list) > MaxSources {
		return nil, fmt.Errorf("known_repos: more than %d sources", MaxSources)
	}
	set := &Set{}
	seen := map[string]bool{}
	for _, s := range list {
		if err := validate(s); err != nil {
			return nil, err
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("known_repos: id %q is used twice", s.ID)
		}
		seen[s.ID] = true
		set.sources = append(set.sources, s)
		var hosts []string
		for _, h := range s.RepoHosts {
			hosts = append(hosts, strings.ToLower(strings.Trim(h, "/")))
		}
		set.byHost = append(set.byHost, hosts)
	}
	return set, nil
}

func validate(s Source) error {
	if !idRe.MatchString(s.ID) {
		return fmt.Errorf("known_repos: id %q must be 1-48 characters of a-z, 0-9 and -", s.ID)
	}
	if strings.TrimSpace(s.Name) == "" || len(s.Name) > 64 || strings.ContainsAny(s.Name, "<>\"'&\n\r") {
		return fmt.Errorf("known_repos: %s: name is empty, longer than 64 bytes or has unsafe characters", s.ID)
	}
	if len(s.Origins)+len(s.Labels)+len(s.RepoHosts) == 0 {
		return fmt.Errorf("known_repos: %s: needs at least one of origins, labels, repo_hosts", s.ID)
	}
	for _, l := range [][]string{s.Origins, s.Labels, s.RepoHosts, s.Packages} {
		if len(l) > maxItems {
			return fmt.Errorf("known_repos: %s: more than %d entries in a list", s.ID, maxItems)
		}
		for _, v := range l {
			if v == "" || len(v) > maxLen || strings.ContainsAny(v, "\n\r\t") {
				return fmt.Errorf("known_repos: %s: bad entry %q", s.ID, v)
			}
		}
	}
	for _, h := range s.RepoHosts {
		if strings.Contains(h, "://") || strings.ContainsAny(h, " @?#") {
			return fmt.Errorf("known_repos: %s: repo_hosts entry %q must be host or host/path, without scheme", s.ID, h)
		}
	}
	for _, p := range s.Packages {
		if i := strings.IndexByte(p, '*'); p == "*" || (i >= 0 && i != len(p)-1) {
			return fmt.Errorf("known_repos: %s: package pattern %q: use a name or a prefix with one * at the end", s.ID, p)
		}
	}
	if len(s.CPE) > maxItems {
		return fmt.Errorf("known_repos: %s: more than %d cpe entries", s.ID, maxItems)
	}
	for _, m := range s.CPE {
		if len(m.Packages) == 0 || len(m.Products) == 0 || len(m.Packages) > maxItems || len(m.Products) > 8 {
			return fmt.Errorf("known_repos: %s: a cpe entry needs 1 to %d packages and 1 to 8 products", s.ID, maxItems)
		}
		for _, p := range m.Packages {
			if p == "" || len(p) > maxLen || strings.ContainsAny(p, "* \n\r\t") || strings.HasPrefix(p, "#") {
				return fmt.Errorf("known_repos: %s: bad cpe package %q (a name; # stands for digits)", s.ID, p)
			}
		}
		for _, p := range m.Products {
			if !productRe.MatchString(p) {
				return fmt.Errorf("known_repos: %s: cpe product %q must be vendor:product", s.ID, p)
			}
		}
		if len(m.Partial) > maxLen || strings.ContainsAny(m.Partial, "<>\"'&\n\r") {
			return fmt.Errorf("known_repos: %s: cpe partial is too long or has unsafe characters", s.ID)
		}
	}
	if s.Advisory != "" && !strings.HasPrefix(s.Advisory, "https://") {
		return fmt.Errorf("known_repos: %s: advisory must be an https:// URL", s.ID)
	}
	return nil
}

// Sources returns the entries of the list (a copy).
func (s *Set) Sources() []Source {
	if s == nil {
		return nil
	}
	return append([]Source(nil), s.sources...)
}

// norm lower-cases and drops everything but letters and digits, so that the RPM vendor
// "Docker, Inc." (reported as "Docker-Inc.") equals "Docker Inc".
func norm(v string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(v) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// repoMatch: repo is "host/path suite" as the agent reports it.
func repoMatch(repo, entry string) bool {
	r := strings.ToLower(repo)
	if i := strings.IndexByte(r, ' '); i >= 0 {
		r = r[:i]
	}
	r = strings.Trim(r, "/")
	return r == entry || strings.HasPrefix(r, entry+"/")
}

// Match returns the known source of a package source (apt origin, label, repository "host/path suite";
// for RPM the origin is the vendor and repo is empty), or nil. When repo is set and the entry has
// repo_hosts, only the repository decides.
func (s *Set) Match(origin, label, repo string) *Source {
	if s == nil {
		return nil
	}
	o, l := norm(origin), norm(label)
	for i := range s.sources {
		src := &s.sources[i]
		if repo != "" && len(src.RepoHosts) > 0 {
			for _, h := range s.byHost[i] {
				if repoMatch(repo, h) {
					return src
				}
			}
			continue
		}
		if o != "" {
			for _, v := range src.Origins {
				if norm(v) == o {
					return src
				}
			}
		}
		if l != "" {
			for _, v := range src.Labels {
				if norm(v) == l {
					return src
				}
			}
		}
	}
	return nil
}

// MatchPackage is Match for one package: when the entry lists package names, the name must be one of them.
func (s *Set) MatchPackage(name, origin, label, repo string) *Source {
	src := s.Match(origin, label, repo)
	if src == nil || len(src.Packages) == 0 {
		return src
	}
	n := strings.ToLower(name)
	for _, p := range src.Packages {
		p = strings.ToLower(p)
		if pre, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(n, pre) {
				return src
			}
		} else if n == p {
			return src
		}
	}
	return nil
}
