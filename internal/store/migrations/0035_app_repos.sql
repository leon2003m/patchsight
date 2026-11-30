-- Repository detection and update notices for composer applications.
--
-- app_repo_mappings: mappings an admin confirmed in the UI. They behave like
-- [[advisories.app]] entries of the config (the config wins on a conflict).
-- app_repo_suggestions: verified candidates (never unverified ones). state is
-- pending, rejected (never suggested again) or confirmed.
-- app_repo_checks: when detection last ran for a composer name, and how many
-- candidates failed verification (diagnostics only, never shown as suggestions).
-- app_release_state: the latest release of a mapped repository. These are
-- update notices, not security findings: nothing here feeds coverage or findings.
-- app_update_notified: which (target, application, version) was announced in chat.
CREATE TABLE app_repo_mappings (
  name TEXT PRIMARY KEY,
  repo TEXT NOT NULL,
  confirmed_by TEXT NOT NULL,
  confirmed_at TEXT NOT NULL
);
CREATE TABLE app_repo_suggestions (
  name TEXT NOT NULL,
  repo TEXT NOT NULL,
  source TEXT NOT NULL,
  archived INTEGER NOT NULL DEFAULT 0,
  tag_state TEXT NOT NULL,
  version TEXT NOT NULL,
  ref TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending',
  checked_at TEXT NOT NULL,
  PRIMARY KEY (name, repo)
);
CREATE TABLE app_repo_checks (
  name TEXT PRIMARY KEY,
  checked_at TEXT NOT NULL,
  unverified INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE app_release_state (
  repo TEXT PRIMARY KEY,
  latest TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT '',
  last_try TEXT NOT NULL,
  last_ok TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE app_update_notified (
  target TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  hosts INTEGER NOT NULL,
  notified_at TEXT NOT NULL,
  PRIMARY KEY (target, name, version)
);
