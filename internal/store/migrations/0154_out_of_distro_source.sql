-- Package sources (/sources): the agent now reports the Release label and the repository (host, path, suite)
-- next to the "o=" origin, because aptly, reprepro and freight repositories carry placeholder origins.
-- "source" is the name the pages group and show: the origin when it is a real name, else the label, else the
-- repository. Rows from older agents have no label or repository: their source is the origin.
ALTER TABLE out_of_distro ADD COLUMN label TEXT NOT NULL DEFAULT '';
ALTER TABLE out_of_distro ADD COLUMN repo TEXT NOT NULL DEFAULT '';
ALTER TABLE out_of_distro ADD COLUMN source TEXT NOT NULL DEFAULT '';
UPDATE out_of_distro SET source = origin;
CREATE INDEX IF NOT EXISTS out_of_distro_source ON out_of_distro(source, host);
