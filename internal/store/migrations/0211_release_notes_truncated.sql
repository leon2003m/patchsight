-- The release notes were longer than the analysis reads: the flags do not cover the whole release. Rows that were
-- cut before this column existed get a new notes_hash (the cut text now ends in a mark) and are analysed again.
ALTER TABLE release_notes ADD COLUMN truncated INTEGER NOT NULL DEFAULT 0;
