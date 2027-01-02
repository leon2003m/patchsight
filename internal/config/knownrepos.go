package config

import "patchsight/internal/knownrepo"

// KnownRepos is [known_repos]. The built-in list of well-known third-party repositories
// (Docker, Grafana, PostgreSQL PGDG, Zabbix) is always active: it only adds the label
// "known source: <name>, tracked" and never makes a package covered. File (optional) is a TOML
// file with [[source]] blocks that adds to, replaces (same id) or removes (disabled = true) entries.
type KnownRepos struct {
	File string `toml:"file"`
}

// Set returns the compiled list: the built-in entries with the changes of the file.
func (k KnownRepos) Set() (*knownrepo.Set, error) { return knownrepo.Load(k.File) }
