// Package knownmod maps the Go module path of a program (and the probe id of a program that has a version file) that PatchSight finds on a host to its
// NVD CPE vendor and product. The list is shipped with the binary (known_modules.toml) and is the
// only source of such a mapping: nothing is guessed from a name. A module that is not in the list
// has no CPE and is shown as "detected, not covered".
package knownmod

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

//go:embed known_modules.toml
var data []byte

// Module is one entry of the list.
type Module struct {
	Path    string `toml:"path"`
	Name    string `toml:"name"`
	Vendor  string `toml:"vendor"`
	Product string `toml:"product"`
}

type file struct {
	Module []Module `toml:"module"`
}

var (
	cpeName = regexp.MustCompile(`^[a-z0-9][a-z0-9_.~+%-]{0,63}$`)
	majorRe = regexp.MustCompile(`/v[0-9]+$`)
	table   = mustLoad()
)

func mustLoad() map[string]Module {
	m, err := parse(data)
	if err != nil {
		panic("knownmod: built-in list: " + err.Error())
	}
	return m
}

func parse(b []byte) (map[string]Module, error) {
	var f file
	if _, err := toml.Decode(string(b), &f); err != nil {
		return nil, err
	}
	out := make(map[string]Module, len(f.Module))
	for _, m := range f.Module {
		if m.Path == "" || m.Name == "" || !cpeName.MatchString(m.Vendor) || !cpeName.MatchString(m.Product) {
			return nil, fmt.Errorf("invalid entry %q", m.Path)
		}
		k := key(m.Path)
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("duplicate entry %q", m.Path)
		}
		out[k] = m
	}
	return out, nil
}

// key is the lookup key of a module path: lower case (the hosting sites ignore case), without a major version suffix.
func key(path string) string { return strings.ToLower(majorRe.ReplaceAllString(path, "")) }

// Lookup returns the entry of a Go module path (a /vN suffix and the case of the path are ignored).
func Lookup(path string) (Module, bool) {
	m, ok := table[key(path)]
	return m, ok
}
