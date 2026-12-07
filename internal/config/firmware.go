package config

import (
	"fmt"
	"time"
)

// Age limit of a host's own firmware scan (Zabbix item patchsight.firmware).
const (
	FirmwareDefaultAgentMaxAge = 72 * time.Hour
	FirmwareMinAgentMaxAge     = 24 * time.Hour
	FirmwareMaxAgentMaxAge     = 720 * time.Hour
)

// Firmware is the [firmware] section: the firmware inventory (docs/FIRMWARE.md). The data comes from
// the Zabbix item patchsight.firmware; PatchSight connects to no host for it. Off by default.
type Firmware struct {
	Enabled bool `toml:"enabled"`
	// AgentMaxAge is how old the scan of a host may be. Older: the host is not covered. Default 72h,
	// 24h..720h. The host scans once a day.
	AgentMaxAge Duration `toml:"agent_max_age"`
}

func (f *Firmware) applyDefaults() {
	if f.AgentMaxAge.Duration == 0 {
		f.AgentMaxAge.Duration = FirmwareDefaultAgentMaxAge
	}
}

func (f Firmware) validate() error {
	if d := f.AgentMaxAge.Duration; d < FirmwareMinAgentMaxAge || d > FirmwareMaxAgentMaxAge {
		return fmt.Errorf("config: firmware.agent_max_age must be between 24h and 720h")
	}
	return nil
}
