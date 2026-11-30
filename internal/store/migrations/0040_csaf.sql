-- External assets (step B): vendor CSAF 2.0 advisories.
-- An asset names the CSAF providers it uses (a JSON list of provider names) and
-- may name CSAF product ids that mean it.
ALTER TABLE assets ADD COLUMN csaf TEXT NOT NULL DEFAULT '[]';
ALTER TABLE assets ADD COLUMN csaf_products TEXT NOT NULL DEFAULT '[]';

-- One row per CSAF document seen in a provider's changes.csv. modified is the
-- timestamp the provider gave. scope identifies the set of asset product keys
-- the document was reduced for (a changed asset set makes a document due again).
-- data is a JSON list of the matches for the assets (empty text = the document
-- names none of them). The feed state of a provider is feed_state 'csaf:<name>'.
CREATE TABLE csaf_docs (
  provider TEXT NOT NULL, path TEXT NOT NULL,
  modified TEXT NOT NULL, scope TEXT NOT NULL, data TEXT NOT NULL,
  PRIMARY KEY (provider, path)
) STRICT;
