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
	// MatchCVEs matches the firmware components to CVEs by hardware and firmware CPEs (docs/FIRMWARE.md,
	// "Matching to CVEs"). Needs enabled and the NVD feed (nvd.url). Off by default.
	MatchCVEs bool `toml:"match_cves"`
}

func (f *Firmware) applyDefaults() { defaultAge(&f.AgentMaxAge, FirmwareDefaultAgentMaxAge) }

func (f Firmware) validate() error {
	return checkAge("firmware", f.AgentMaxAge, FirmwareMinAgentMaxAge, FirmwareMaxAgentMaxAge)
}

// defaultAge sets an unset duration to def.
func defaultAge(d *Duration, def time.Duration) {
	if d.Duration == 0 {
		d.Duration = def
	}
}

// checkAge checks the agent_max_age of the section name against its limits.
func checkAge(name string, d Duration, lo, hi time.Duration) error {
	if d.Duration < lo || d.Duration > hi {
		return fmt.Errorf("config: %s.agent_max_age must be between %s and %s", name, durText(lo), durText(hi))
	}
	return nil
}

// durText writes a whole number of hours as "24h".
func durText(d time.Duration) string { return fmt.Sprintf("%dh", int(d.Hours())) }
