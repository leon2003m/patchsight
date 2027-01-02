-- Before the stale-report fix, a stale hop report was stored as "image not in registry" and waited 24 hours for the
-- next try. Make these rows due again once (the old text cannot be matched safely, so all of them: one extra Harbor lookup each).
UPDATE image_scans SET scanned_at = '1970-01-01T00:00:00Z' WHERE ok = 0 AND error LIKE 'image not in registry%';
