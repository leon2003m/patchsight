package knownmod

import (
	_ "embed"
	"fmt"
	"regexp"

	"github.com/BurntSushi/toml"
)

//go:embed known_probes.toml
var probeData []byte

// Probe is one program that the host scanner identifies from a version file or header of its own.
type Probe struct {
	ID       string `toml:"id"`
	Name     string `toml:"name"`
	Evidence string `toml:"evidence"`
	// Vendor and Product are the NVD CPE of the program; both are empty when the NVD dictionary has no product for it.
	Vendor  string `toml:"vendor"`
	Product string `toml:"product"`
}

type probeFile struct {
	Probe []Probe `toml:"probe"`
}

var (
	probeID    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,63}$`)
	probeTable = mustLoadProbes()
)

func mustLoadProbes() map[string]Probe {
	m, err := parseProbes(probeData)
	if err != nil {
		panic("knownmod: built-in probe list: " + err.Error())
	}
	return m
}

func parseProbes(b []byte) (map[string]Probe, error) {
	var f probeFile
	if _, err := toml.Decode(string(b), &f); err != nil {
		return nil, err
	}
	out := make(map[string]Probe, len(f.Probe))
	for _, p := range f.Probe {
		bothSet := p.Vendor != "" && p.Product != ""
		noneSet := p.Vendor == "" && p.Product == ""
		if !probeID.MatchString(p.ID) || p.Name == "" || p.Evidence == "" || !(bothSet || noneSet) ||
			(bothSet && !(cpeName.MatchString(p.Vendor) && cpeName.MatchString(p.Product))) {
			return nil, fmt.Errorf("invalid probe %q", p.ID)
		}
		if _, dup := out[p.ID]; dup {
			return nil, fmt.Errorf("duplicate probe %q", p.ID)
		}
		out[p.ID] = p
	}
	return out, nil
}

// LookupProbe returns the entry of a probe id.
func LookupProbe(id string) (Probe, bool) {
	p, ok := probeTable[id]
	return p, ok
}
