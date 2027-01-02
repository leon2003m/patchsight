package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"patchsight/internal/agentbundle"
)

// Agent rollout states of a host. They say how far the PatchSight agent side is rolled out on the host, read only from
// Zabbix data. The states are exclusive; the first rule that matches wins.
const (
	// RolloutOK: the host runs this server's agent scripts, or it is off and shows no sign of a gap.
	RolloutOK = "ok"
	// RolloutTemplateMissing: Zabbix knows the host but it has no patchsight.* item: the PatchSight template is not linked.
	RolloutTemplateMissing = "template-missing"
	// RolloutScriptsMissing: template items exist, but the host never delivered a value (the built-in OS item does not count) and no bundle fingerprint arrived
	// (items unsupported: UserParameter and helper scripts are not installed, or the first run is still due).
	RolloutScriptsMissing = "scripts-missing"
	// RolloutScriptsOutdated: the host delivers fresh data, but its bundle fingerprint differs from this server's or is absent.
	RolloutScriptsOutdated = "scripts-outdated"
	// RolloutScriptsWaiting: like scripts-outdated, but the last bundle report is older than the change of this
	// server's fingerprint, which is at most bundleWait ago. It needs no action and is not counted as outdated.
	RolloutScriptsWaiting = "scripts-waiting"
)

// bundleWait is how long after a fingerprint change an older bundle report is awaited to be replaced: the delay of the
// item patchsight.agent.bundle in the templates (1h) and the same again as grace.
const bundleWait = 2 * time.Hour

// RolloutStates are the states that need action, in display order. RolloutOK is not in the list.
var RolloutStates = []string{RolloutTemplateMissing, RolloutScriptsMissing, RolloutScriptsOutdated}

// RolloutLabel is the short text of a state for lists.
func RolloutLabel(state string) string {
	switch state {
	case RolloutTemplateMissing:
		return "template not linked"
	case RolloutScriptsMissing:
		return "agent scripts missing"
	case RolloutScriptsOutdated:
		return "agent scripts outdated"
	case RolloutScriptsWaiting:
		return "agent scripts: waiting for the next report"
	}
	return "ok"
}

// RolloutFix is the exact fix for a state.
func RolloutFix(state string) string {
	switch state {
	case RolloutTemplateMissing:
		return "Link the PatchSight template to the host in Zabbix, or run patchsight setup-zabbix -host-group <group> again (it links the template to every host of the group)."
	case RolloutScriptsMissing:
		return "Install the agent scripts: playbooks/agent-install.yml or lab/agent/install.sh (docs/INSTALL.md 2.1). The package items run once an hour, so a first value can take that long."
	case RolloutScriptsOutdated:
		return "Run install.sh or the agent playbook again (docs/ZABBIX-KEYS.md)."
	}
	return ""
}

// rolloutState derives the state of a host of the inventory. noItems is HostSnapshot.NoAgentItems. A host that is
// switched off has no fresh item: it is shown as stale elsewhere, never as script drift (see agentOutdated).
func rolloutState(noItems bool, bundle, bundleAt, packagesAt, clocks string, changed, now time.Time) string {
	switch {
	case noItems:
		return RolloutTemplateMissing
	case agentOutdated(bundle, packagesAt, clocks, now):
		if awaitingBundle(bundle, bundleAt, changed, now) {
			return RolloutScriptsWaiting
		}
		return RolloutScriptsOutdated
	case bundle == "" && reportedAt(packagesAt, scriptClocks(clocks)) == "":
		return RolloutScriptsMissing
	}
	return RolloutOK
}

// awaitingBundle reports whether the host's bundle report (bundleAt, its Zabbix clock) says nothing about this
// server's fingerprint yet: it is older than the change (changed), and the change is at most bundleWait ago. A host
// without a bundle report is never awaited.
func awaitingBundle(bundle, bundleAt string, changed, now time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, bundleAt)
	if err != nil || bundle == "" || changed.IsZero() {
		return false
	}
	d := now.Sub(changed)
	return at.Before(changed) && d <= bundleWait && d >= -FutureTolerance
}

// noteExpectedBundle records when this database first saw the fingerprint this server expects. The same fingerprint
// keeps its time, so a restart without new agent scripts does not start a new wait.
func (s *Store) noteExpectedBundle(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO agent_bundle_expected(id, fingerprint, since) VALUES (1,?,?)
ON CONFLICT(id) DO UPDATE SET fingerprint=excluded.fingerprint, since=excluded.since WHERE fingerprint<>excluded.fingerprint`,
		agentbundle.Expected, s.ts())
	return err
}

// bundleChangedAt is the recorded time of this server's fingerprint, the zero time when there is none.
func (s *Store) bundleChangedAt(ctx context.Context) (time.Time, error) {
	var v string
	err := s.q().QueryRowContext(ctx, `SELECT since FROM agent_bundle_expected WHERE fingerprint=?`, agentbundle.Expected).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, v)
}

// RolloutCounts counts the hosts per non-ok state. The states count inventory hosts only, as the status API does.
type RolloutCounts struct {
	TemplateMissing, ScriptsMissing, ScriptsOutdated int
	// Uninventoried counts the Zabbix hosts without any PatchSight item that are not in the inventory and that the
	// assets file does not cover either. They are no part of TemplateMissing: they can be web checks or SNMP devices.
	Uninventoried int
}

// Total is the number of hosts that need action.
func (c RolloutCounts) Total() int {
	return c.TemplateMissing + c.ScriptsMissing + c.ScriptsOutdated + c.Uninventoried
}

// Of returns the count of one state.
func (c RolloutCounts) Of(state string) int {
	switch state {
	case RolloutTemplateMissing:
		return c.TemplateMissing
	case RolloutScriptsMissing:
		return c.ScriptsMissing
	case RolloutScriptsOutdated:
		return c.ScriptsOutdated
	}
	return 0
}

func (c *RolloutCounts) add(state string) {
	switch state {
	case RolloutTemplateMissing:
		c.TemplateMissing++
	case RolloutScriptsMissing:
		c.ScriptsMissing++
	case RolloutScriptsOutdated:
		c.ScriptsOutdated++
	}
}

// CountRollout counts the states of the host rows; uninventoried is the number of RolloutCounts.Uninventoried.
func CountRollout(hosts []HostSummary, uninventoried int) RolloutCounts {
	c := RolloutCounts{Uninventoried: uninventoried}
	for _, h := range hosts {
		c.add(h.Rollout)
	}
	return c
}

// RolloutCountsAll counts the states of all inventory hosts in one read (for patchsight doctor). It never writes.
// Uninventoried stays 0: the doctor knows which of those hosts the assets file covers.
func (s *Store) RolloutCountsAll(ctx context.Context) (RolloutCounts, error) {
	var c RolloutCounts
	changed, err := s.bundleChangedAt(ctx)
	if err != nil {
		return c, err
	}
	rows, err := s.q().QueryContext(ctx, `SELECT h.no_agent_items, h.agent_bundle, h.agent_bundle_at, h.packages_at, `+itemClocksSQL+` FROM hosts h WHERE `+notParkedSQL("h"))
	if err != nil {
		return c, err
	}
	defer rows.Close()
	now := s.now()
	for rows.Next() {
		var no bool
		var bundle, bundleAt, pkgs, clocks string
		if err := rows.Scan(&no, &bundle, &bundleAt, &pkgs, &clocks); err != nil {
			return c, err
		}
		c.add(rolloutState(no, bundle, bundleAt, pkgs, clocks, changed, now))
	}
	return c, rows.Err()
}
