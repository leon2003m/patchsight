-- NVD matches of third-party packages that are left out because the vulnerability scan reports the same CVE. A scan
-- that stops reporting the CVE puts them back into findings (thirdparty_match.go).
CREATE TABLE third_party_suppressed (
  host           TEXT NOT NULL,
  pkg            TEXT NOT NULL,
  installed      TEXT NOT NULL,
  vuln_id        TEXT NOT NULL,
  severity       TEXT NOT NULL,
  fixed_version  TEXT NOT NULL,
  status         TEXT NOT NULL,
  title          TEXT NOT NULL,
  url            TEXT NOT NULL,
  source_name    TEXT NOT NULL,
  source_version TEXT NOT NULL,
  first_seen     TEXT NOT NULL,
  PRIMARY KEY (host, pkg, installed, vuln_id)
) WITHOUT ROWID;

-- The matches left out before this table existed are unknown: no package is covered until the next match.
UPDATE third_party_matches SET matched=0;
