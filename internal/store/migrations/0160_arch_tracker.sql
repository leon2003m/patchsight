-- Arch Linux Security Tracker (docs/ARCHITECTURE.md, "Scanners"): the advisory groups (AVG) that PatchSight
-- downloads from security.archlinux.org and matches against the packages of Arch Linux hosts. One row per
-- package and group. arch_feed is the state of the download (one row, like a row of exploit_feeds; it has its own
-- table because exploit_feeds only accepts the names kev and epss).
--   status    as the tracker says: Vulnerable, Fixed, Not affected, Unknown (others are kept as they come)
--   affected  the newest version known to be affected ('' = not given)
--   fixed     the version that fixes the group ('' = no fix released)
--   issues    the CVE ids of the group, comma separated
CREATE TABLE arch_tracker (
  pkg      TEXT NOT NULL,
  avg      TEXT NOT NULL,
  status   TEXT NOT NULL,
  severity TEXT NOT NULL,
  kind     TEXT NOT NULL DEFAULT '',
  affected TEXT NOT NULL DEFAULT '',
  fixed    TEXT NOT NULL DEFAULT '',
  issues   TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (pkg, avg)
) WITHOUT ROWID;

CREATE TABLE arch_feed (
  id        INTEGER PRIMARY KEY CHECK (id = 1),
  last_try  TEXT NOT NULL,
  last_ok   TEXT NOT NULL DEFAULT '',
  rows      INTEGER NOT NULL DEFAULT 0,
  data_date TEXT NOT NULL DEFAULT '',
  error     TEXT NOT NULL DEFAULT ''
);
