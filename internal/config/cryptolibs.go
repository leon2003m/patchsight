package config

import (
	"fmt"

	"patchsight/internal/cryptolibs"
)

// CryptoLibs is [cryptography_libs]: which packages the cryptography library inventory
// (/cryptography/libraries) lists. The built-in list is on by default: the page only
// reads the inventory that PatchSight already has. Disable drops built-in
// families by name; [[cryptography_libs.family]] blocks add a family or, with the
// name of a built-in one, replace it.
type CryptoLibs struct {
	Disable []string       `toml:"disable"`
	Family  []CryptoFamily `toml:"family"`
}

// CryptoFamily is one [[cryptography_libs.family]] block. Each list holds package
// names or prefixes with one * at the end, matched without regard to case. os is the
// dpkg list of a host and the OS packages of an image; the other lists are language
// ecosystems (golang, java, cargo and nuget are matched in container images only).
type CryptoFamily struct {
	Name     string   `toml:"name"`
	OS       []string `toml:"os"`
	PyPI     []string `toml:"pypi"`
	NPM      []string `toml:"npm"`
	Composer []string `toml:"composer"`
	Golang   []string `toml:"golang"`
	Java     []string `toml:"java"`
	Cargo    []string `toml:"cargo"`
	NuGet    []string `toml:"nuget"`
}

// Set returns the compiled cryptography library list: the defaults with the changes of c.
func (c CryptoLibs) Set() (*cryptolibs.Set, error) {
	extra := make([]cryptolibs.Family, 0, len(c.Family))
	for _, f := range c.Family {
		extra = append(extra, cryptolibs.Family{Name: f.Name, Patterns: map[string][]string{
			cryptolibs.EcoOS: f.OS, cryptolibs.EcoPyPI: f.PyPI, cryptolibs.EcoNPM: f.NPM, cryptolibs.EcoComposer: f.Composer,
			cryptolibs.EcoGo: f.Golang, cryptolibs.EcoJava: f.Java, cryptolibs.EcoCargo: f.Cargo, cryptolibs.EcoNuGet: f.NuGet,
		}})
	}
	return cryptolibs.Build(c.Disable, extra)
}

func (c CryptoLibs) validate() error {
	if _, err := c.Set(); err != nil {
		return fmt.Errorf("config: cryptography_libs: %w", err)
	}
	return nil
}
