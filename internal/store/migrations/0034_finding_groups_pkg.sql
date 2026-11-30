-- Orphaned-package candidates (packages only dpkg's status file knows) are found
-- from the group's representative package: look them up by index, not by scan.
CREATE INDEX finding_groups_pkg ON finding_groups(pkg, host, installed);
