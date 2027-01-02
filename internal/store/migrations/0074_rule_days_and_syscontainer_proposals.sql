-- Days on which the counting rule of the history numbers changed. The charts
-- mark them ("counting rule changed"): the days before use the old rule, so a
-- step on that day is not a real change of the fleet. A migration that changes
-- what a stored daily number means adds a row here (day = unix day, UTC).
CREATE TABLE history_rule_days (
    day  INTEGER NOT NULL,
    rule TEXT NOT NULL,
    note TEXT NOT NULL,
    PRIMARY KEY (day, rule)
) WITHOUT ROWID, STRICT;

-- Migration 0073: the tier Watch, and the kernel findings of system containers
-- left out of every count. Both change the numbers of the daily snapshots.
INSERT INTO history_rule_days(day, rule, note) VALUES
 (CAST(strftime('%s','now') AS INTEGER) / 86400, 'tier-watch', 'the tier Watch was added (a finding without a fix that is not on the KEV list is no longer Now)'),
 (CAST(strftime('%s','now') AS INTEGER) / 86400, 'system-container-kernel', 'the kernel findings of system containers are no longer counted in the host numbers');

-- Open proposals of system containers may still hold kernel packages that have
-- no effect in a container (a build before this rule wrote them). At start,
-- ensureSystemContainerProposals brings them in line, through the proposal state
-- machine, and sets this row to ok.
INSERT OR REPLACE INTO summary_state(k, v) VALUES ('proposals_syscont', 'stale');
