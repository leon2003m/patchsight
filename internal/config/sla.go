package config

import (
	"errors"
	"fmt"
)

// SLA is [sla]: the SLA clock (docs/CONFIG.md). It measures how long a fixable finding stays open.
// It never blocks or changes anything. Off by default.
type SLA struct {
	Enabled bool `toml:"enabled"`
	// ActNowDays, HighDays and RestDays are the days allowed to fix a finding in the act-now tier
	// (tier "now" or on KEV), the high tier ("soon") and the rest ("plan"). 0 = the default.
	ActNowDays int `toml:"act_now_days"`
	HighDays   int `toml:"high_days"`
	RestDays   int `toml:"rest_days"`
}

// Defaults of [sla], and the largest value of a limit.
const (
	DefaultSLAActNowDays = 7
	DefaultSLAHighDays   = 30
	DefaultSLARestDays   = 90
	MaxSLADays           = 3650
)

func orDefault(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

// Days returns the limits for the act-now, high and rest tier, defaults filled in.
func (s SLA) Days() [3]int {
	return [3]int{orDefault(s.ActNowDays, DefaultSLAActNowDays), orDefault(s.HighDays, DefaultSLAHighDays), orDefault(s.RestDays, DefaultSLARestDays)}
}

func (s SLA) validate(historyOn bool) error {
	for _, l := range []struct {
		key string
		d   int
	}{{"act_now_days", s.ActNowDays}, {"high_days", s.HighDays}, {"rest_days", s.RestDays}} {
		if l.d < 0 || l.d > MaxSLADays {
			return fmt.Errorf("config: sla.%s must be between 1 and %d (0 = default)", l.key, MaxSLADays)
		}
	}
	if s.Enabled && !historyOn {
		return errors.New("config: sla.enabled needs history.enabled: the clock starts at the time the history saw the fix")
	}
	return nil
}
