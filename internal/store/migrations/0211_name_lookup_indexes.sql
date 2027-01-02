-- "Which hosts have this package" (chat, MCP check_vuln) compares names without
-- case. These indexes make that one lookup over all hosts, not a scan of every
-- package row (InstalledPackagesScoped, InstalledLangPackagesScoped).
CREATE INDEX packages_by_lower_name      ON packages(lower(name));
CREATE INDEX packages_by_lower_source    ON packages(lower(source_name)) WHERE source_name <> '';
CREATE INDEX lang_packages_by_lower_name ON lang_packages(lower(name));
