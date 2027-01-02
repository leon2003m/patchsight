package config

import (
	"fmt"
	"log/slog"

	"github.com/BurntSushi/toml"
)

// applyCryptographyNames maps the new TOML names [cryptography] and [cryptography_libs] onto the
// fields Crypto and CryptoLibs. The old names [crypto] and [crypto_libs] stay readable and log one
// deprecation line. Setting both names of one section is an error.
func (c *Config) applyCryptographyNames(md toml.MetaData) error {
	for _, p := range []struct {
		oldName, newName string
		move             func()
	}{
		{"crypto", "cryptography", func() { c.Crypto = c.Cryptography }},
		{"crypto_libs", "cryptography_libs", func() { c.CryptoLibs = c.CryptographyLibs }},
	} {
		oldSet, newSet := md.IsDefined(p.oldName), md.IsDefined(p.newName)
		switch {
		case oldSet && newSet:
			return fmt.Errorf("config: [%s] and [%s] are both set: [%s] is the old name of [%s], keep only [%s]", p.oldName, p.newName, p.oldName, p.newName, p.newName)
		case oldSet:
			slog.Warn("config: [" + p.oldName + "] is deprecated, rename it to [" + p.newName + "]")
		case newSet:
			p.move()
		}
	}
	return nil
}
