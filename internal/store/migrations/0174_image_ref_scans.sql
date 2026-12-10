-- Image scan attempts per (digest, scan reference). image_scans keeps one result per digest;
-- the scan reference (registry/repo@digest) is chosen by the host that reports the container,
-- so the scanner must try the references of a digest fairly and remember each attempt.
--   ok        1 = a scan through exactly this reference succeeded (the reference holds the digest)
--   error     the last failure of this reference ('' after a success)
--   retry_at  Unix seconds: the scanner skips the reference until then (0 = no wait)
CREATE TABLE image_ref_scans (
    digest     TEXT NOT NULL,
    ref        TEXT NOT NULL,
    ok         INTEGER NOT NULL DEFAULT 0,
    error      TEXT NOT NULL DEFAULT '',
    scanned_at TEXT NOT NULL DEFAULT '',
    retry_at   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (digest, ref)
) STRICT, WITHOUT ROWID;

-- An existing successful scan went through the reference it stored: keep that as a proof so an
-- upgrade does not scan every image again.
INSERT INTO image_ref_scans(digest, ref, ok, error, scanned_at, retry_at)
SELECT digest, ref, 1, '', scanned_at, 0 FROM image_scans WHERE ok=1 AND ref<>'';
