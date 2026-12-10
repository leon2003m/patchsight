package config

// Sandboxed is the [sandboxed] section: snaps, flatpak applications and AppImage files on the hosts. The data
// comes from the Zabbix item patchsight.sandboxed; PatchSight connects to no host for it. Off by default.
// With the switch on, a host that does not deliver a current list is not covered (unknown, never clean), and
// every application found counts as not covered unless a product match exists.
type Sandboxed struct {
	Enabled bool `toml:"enabled"`
}
