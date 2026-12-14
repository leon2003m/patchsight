package config

// MainSoftware is the [mainsoftware] section: the main software of each host (the application the host is for).
// Container images and vendor packages come from data PatchSight reads anyway. A git checkout needs the Zabbix
// item patchsight.git.checkouts: GitCheckouts turns the read of that item on. PatchSight connects to no host
// for it. The release check itself follows [advisories] update_check. Off by default.
type MainSoftware struct {
	GitCheckouts bool `toml:"git_checkouts"`
}
