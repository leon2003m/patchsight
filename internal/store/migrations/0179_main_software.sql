-- "Main software" of a host: the software that the host is for, tracked for new feature and security
-- releases. Update notices only: nothing here feeds findings, coverage or review items.
--
-- git_checkouts: the git checkouts that the agent script pw-git-checkouts.sh reported (Zabbix item
-- patchsight.git.checkouts). remote never holds credentials (stripped on the host and again on ingest).
-- main_software: the entries an admin confirmed. kind is git (ref = checkout path), docker (ref = container
-- name), pkg (ref = package name; repo may be empty: classified by version number only) or manual (ref = the
-- name the admin gave; version_manual is the version the admin confirmed on version_at).
-- Neither table has a foreign key to hosts: every snapshot rewrites the hosts table, and an admin's decision
-- must survive that. A host that is gone from Zabbix has no checkout (see PruneGitCheckouts) and its entries
-- are not checked.
-- containers.image_source: the OCI label org.opencontainers.image.source of the image, a hint for a
-- repository suggestion only.
CREATE TABLE git_checkouts (
  host     TEXT NOT NULL,
  path     TEXT NOT NULL,
  remote   TEXT NOT NULL,
  head     TEXT NOT NULL,
  describe TEXT NOT NULL,
  seen_at  TEXT NOT NULL,
  PRIMARY KEY (host, path)
) STRICT;
CREATE TABLE main_software (
  host           TEXT NOT NULL,
  kind           TEXT NOT NULL,
  ref            TEXT NOT NULL,
  repo           TEXT NOT NULL DEFAULT '',
  version_manual TEXT NOT NULL DEFAULT '',
  confirmed_by   TEXT NOT NULL,
  confirmed_at   TEXT NOT NULL,
  version_at     TEXT NOT NULL,
  PRIMARY KEY (host, kind, ref)
) STRICT;
ALTER TABLE containers ADD COLUMN image_source TEXT NOT NULL DEFAULT '';
