-- Patch history H9: weekly rollup of daily_host_activity for the trends page, so
-- the long ranges read one row per host and week instead of one per host and day.
-- Triggers on daily_host_activity keep it exact for every writer (the upserts of
-- the write paths and the recount). week = (day + 3) / 7, the ISO week (Monday
-- start) of the day. Only the two counters the trends page needs are kept.
CREATE TABLE weekly_host_activity (
  week    INTEGER NOT NULL,
  host_id INTEGER NOT NULL,
  opened  INTEGER NOT NULL DEFAULT 0,
  fixed   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (week, host_id)
) WITHOUT ROWID;

INSERT INTO weekly_host_activity(week, host_id, opened, fixed)
 SELECT (day + 3) / 7, host_id, SUM(opened), SUM(fixed) FROM daily_host_activity GROUP BY 1, host_id;

CREATE TRIGGER wha_ins AFTER INSERT ON daily_host_activity BEGIN
  INSERT INTO weekly_host_activity(week, host_id, opened, fixed) VALUES ((NEW.day + 3) / 7, NEW.host_id, NEW.opened, NEW.fixed)
  ON CONFLICT(week, host_id) DO UPDATE SET opened = opened + excluded.opened, fixed = fixed + excluded.fixed;
END;

CREATE TRIGGER wha_upd AFTER UPDATE ON daily_host_activity BEGIN
  INSERT INTO weekly_host_activity(week, host_id, opened, fixed) VALUES ((OLD.day + 3) / 7, OLD.host_id, -OLD.opened, -OLD.fixed)
  ON CONFLICT(week, host_id) DO UPDATE SET opened = opened + excluded.opened, fixed = fixed + excluded.fixed;
  INSERT INTO weekly_host_activity(week, host_id, opened, fixed) VALUES ((NEW.day + 3) / 7, NEW.host_id, NEW.opened, NEW.fixed)
  ON CONFLICT(week, host_id) DO UPDATE SET opened = opened + excluded.opened, fixed = fixed + excluded.fixed;
END;

CREATE TRIGGER wha_del AFTER DELETE ON daily_host_activity BEGIN
  INSERT INTO weekly_host_activity(week, host_id, opened, fixed) VALUES ((OLD.day + 3) / 7, OLD.host_id, -OLD.opened, -OLD.fixed)
  ON CONFLICT(week, host_id) DO UPDATE SET opened = opened + excluded.opened, fixed = fixed + excluded.fixed;
END;
