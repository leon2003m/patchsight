-- Stored sort values for the lists of /fix (docs/SCALE.md, section 39).
-- funnel_units: the installed and the fixed version of a unit, picked with the version order of the host
-- (the dpkg, rpm, apk or pacman order), and the name of that order. The page of /fix sorts by these
-- columns in SQL. They are written with the unit; a snapshot that changes the OS of a host writes them again.
ALTER TABLE funnel_units ADD COLUMN inst TEXT NOT NULL DEFAULT '';
ALTER TABLE funnel_units ADD COLUMN fixd TEXT NOT NULL DEFAULT '';
ALTER TABLE funnel_units ADD COLUMN ordk TEXT NOT NULL DEFAULT '';
CREATE INDEX funnel_units_inst      ON funnel_units(inst, worst, ncve DESC, host, pkg, ecosystem, ver);
CREATE INDEX funnel_units_inst_desc ON funnel_units(inst DESC, worst, ncve DESC, host, pkg, ecosystem, ver);
CREATE INDEX funnel_units_fixd      ON funnel_units(fixd, worst, ncve DESC, host, pkg, ecosystem, ver);
CREATE INDEX funnel_units_fixd_desc ON funnel_units(fixd DESC, worst, ncve DESC, host, pkg, ecosystem, ver);

-- the units are written again at start-up with the picked versions
UPDATE summary_state SET v='stale' WHERE k='funnel';
