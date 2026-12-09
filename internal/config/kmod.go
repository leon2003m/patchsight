package config

import "time"

// Age limit of a host's kernel module list (Zabbix item patchsight.kmod).
const (
	KmodDefaultAgentMaxAge = 48 * time.Hour
	KmodMinAgentMaxAge     = 6 * time.Hour
	KmodMaxAgentMaxAge     = 720 * time.Hour
)

// Kmod is the [kmod] section: the kernel modules and NIC drivers of the hosts. The data comes from the
// Zabbix item patchsight.kmod; PatchSight connects to no host for it. Off by default.
type Kmod struct {
	Enabled bool `toml:"enabled"`
	// AgentMaxAge is how old the list of a host may be. Older: the host is not covered. Default 48h,
	// 6h..720h.
	AgentMaxAge Duration `toml:"agent_max_age"`
}

func (k *Kmod) applyDefaults() { defaultAge(&k.AgentMaxAge, KmodDefaultAgentMaxAge) }

func (k Kmod) validate() error {
	return checkAge("kmod", k.AgentMaxAge, KmodMinAgentMaxAge, KmodMaxAgentMaxAge)
}
