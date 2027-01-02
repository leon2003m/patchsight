-- Release notes analysis: one row per (repository, release tag). The release notes are read by the local AI
-- once; the result is kept here and is analysed again only when notes_hash changes.
-- state: pending (queued, or the last try failed), done (analysed), none (the release has no notes).
-- notes holds the cleaned and capped text for a pending row only (the queue); it is emptied when the row is done.
-- evidence is a JSON array of {flag, quotes, unverified}. These rows are display data: nothing here feeds
-- findings, coverage or review items.
CREATE TABLE release_notes (
  repo        TEXT NOT NULL,
  version     TEXT NOT NULL,
  notes_hash  TEXT NOT NULL,
  state       TEXT NOT NULL,
  notes       TEXT NOT NULL DEFAULT '',
  security    INTEGER NOT NULL DEFAULT 0,
  feature     INTEGER NOT NULL DEFAULT 0,
  bugfix      INTEGER NOT NULL DEFAULT 0,
  breaking    INTEGER NOT NULL DEFAULT 0,
  summary     TEXT NOT NULL DEFAULT '',
  evidence    TEXT NOT NULL DEFAULT '[]',
  model       TEXT NOT NULL DEFAULT '',
  analyzed_at TEXT NOT NULL DEFAULT '',
  last_try    TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (repo, version)
) STRICT;
