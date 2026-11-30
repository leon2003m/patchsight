-- External assets: reviews (append-only), the feed hash of a finding, and the
-- chat event queue with its dedup table.

-- feed_hash is a hash of the feed entry (source data, version, severity, KEV)
-- the finding was computed from. A review stores the hash it saw; if the entry
-- changes, the review no longer silences the CVE.
ALTER TABLE asset_findings ADD COLUMN feed_hash TEXT NOT NULL DEFAULT '';

CREATE TABLE asset_reviews (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id  TEXT NOT NULL,
    vuln_id   TEXT NOT NULL DEFAULT '',   -- '' = asset-level ack (resets the review timer)
    verdict   TEXT NOT NULL,              -- not_affected | mitigated | affected | ack
    note      TEXT NOT NULL,
    user      TEXT NOT NULL,
    feed_hash TEXT NOT NULL,              -- '' for an asset-level ack
    at        TEXT NOT NULL
) STRICT;
CREATE INDEX asset_reviews_asset ON asset_reviews(asset_id, vuln_id, id);
-- Reviews stay when an asset leaves the config, and nothing rewrites them.
CREATE TRIGGER asset_reviews_no_update BEFORE UPDATE ON asset_reviews
BEGIN SELECT RAISE(ABORT, 'asset_reviews is append-only'); END;
CREATE TRIGGER asset_reviews_no_delete BEFORE DELETE ON asset_reviews
BEGIN SELECT RAISE(ABORT, 'asset_reviews is append-only'); END;

-- Chat events of the external assets, delivered by the proposal notification
-- loop with a cursor per target (a separate id sequence needs its own cursor).
CREATE TABLE asset_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    kind      TEXT NOT NULL,              -- finding | review_due
    asset_id  TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    vuln_id   TEXT NOT NULL DEFAULT '',
    source    TEXT NOT NULL DEFAULT '',
    state     TEXT NOT NULL DEFAULT '',
    severity  TEXT NOT NULL DEFAULT '',
    kev       INTEGER NOT NULL DEFAULT 0,
    reason    TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE TABLE asset_cursor (
    target     TEXT PRIMARY KEY,
    event_id   INTEGER NOT NULL,
    updated_at TEXT NOT NULL
) STRICT;
-- One row per announced pair: a pair is announced once. For a review-due
-- message vuln_id is '' and mark is the time of the last review (or ''), so
-- the next review that falls due announces again.
CREATE TABLE asset_notified (
    asset_id TEXT NOT NULL,
    vuln_id  TEXT NOT NULL,
    mark     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, vuln_id)
) STRICT;
