-- State of the periodic VEX repository download (internal/vexrefresh). One row, like arch_feed; the data
-- itself is a directory in the Trivy cache.
CREATE TABLE vex_feed (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  last_try TEXT NOT NULL,
  last_ok  TEXT NOT NULL DEFAULT '',
  error    TEXT NOT NULL DEFAULT '',
  fails    INTEGER NOT NULL DEFAULT 0 -- failed downloads in a row, for the retry wait
);
