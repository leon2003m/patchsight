-- Software modules: programs that the host scanner finds outside the package manager and that carry their
-- own product identity and version (docs/SOFTWARE-MODULES.md). A module is a row of lang_packages with
-- role 'app': a PHP application (composer root package) or the main module of a Go binary. All other rows are
-- libraries or dependencies (role '').
--   role         '' = dependency or library, 'app' = the program itself
--   cpe_vendor,  the NVD CPE of a Go program, set from the list that ships with PatchSight (internal/knownmod);
--   cpe_product  '' = no known CPE, the module is detected but not covered. The CPE match itself runs through
--                mirror assets of kind 'swmodule' (like firmware), one for each tenant, CPE and version.
ALTER TABLE lang_packages ADD COLUMN role        TEXT NOT NULL DEFAULT '';
ALTER TABLE lang_packages ADD COLUMN cpe_vendor  TEXT NOT NULL DEFAULT '';
ALTER TABLE lang_packages ADD COLUMN cpe_product TEXT NOT NULL DEFAULT '';
UPDATE lang_packages SET role='app' WHERE ecosystem='composer' AND path LIKE '%/vendor/composer/installed.php';
CREATE INDEX lang_packages_app ON lang_packages(host) WHERE role='app';
