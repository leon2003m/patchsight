-- Contextual assessment, part 2 (docs/ASSESSMENT.md): local AI preconditions.

-- The CVE description from Trivy, one per CVE id. Untrusted text, at most 4 KB:
-- it only feeds the extraction prompt and is never shown unescaped or sent to chat.
-- hash is the SHA-256 of the stored text; a changed description gets a new hash.
CREATE TABLE cve_descriptions (
    vuln_id     TEXT PRIMARY KEY,
    hash        TEXT NOT NULL,
    description TEXT NOT NULL,
    updated_at  TEXT NOT NULL
) STRICT;

-- The cached extraction result per CVE id. desc_hash is the description hash the
-- result was made for: a different current hash means "extract again".
--   status:        ok | failed
--   preconditions: JSON array of {fact, question, safe} (validated), '[]' when failed
--   fails/next_try: backoff of failed attempts ('YYYY-MM-DDTHH:MM:SSZ')
--   last_error:    fixed, bounded text for diagnostics, never CVE text
CREATE TABLE cve_preconditions (
    vuln_id       TEXT PRIMARY KEY,
    desc_hash     TEXT NOT NULL,
    status        TEXT NOT NULL,
    preconditions TEXT NOT NULL DEFAULT '[]',
    fails         INTEGER NOT NULL DEFAULT 0,
    next_try      TEXT NOT NULL DEFAULT '',
    last_error    TEXT NOT NULL DEFAULT '',
    updated_at    TEXT NOT NULL
) STRICT;
