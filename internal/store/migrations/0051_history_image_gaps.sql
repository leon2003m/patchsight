-- Patch history H4: scan gaps of an image digest (docs/HISTORY-DESIGN.md 2.3).
-- A failed or limited image scan cannot judge the digest: one open gap row from
-- the first such scan until the next clean scan. Image lives are never closed
-- by a gap; a reader marks a date inside a gap as "state unknown".
CREATE TABLE digest_gaps (
    id        INTEGER PRIMARY KEY,
    digest_id INTEGER NOT NULL,
    from_at   INTEGER NOT NULL,
    until_at  INTEGER,
    kind      TEXT NOT NULL                 -- failed | limits
) STRICT;
CREATE UNIQUE INDEX digest_gaps_open ON digest_gaps(digest_id) WHERE until_at IS NULL;
CREATE INDEX digest_gaps_digest ON digest_gaps(digest_id, from_at);

-- Fingerprint of the findings the open image lives of a digest were last synced
-- to (history_image.go): an unchanged rescan compares one hash and writes nothing.
ALTER TABLE hist_digests ADD COLUMN life_hash TEXT NOT NULL DEFAULT '';
