-- Path classes of the unmanaged files (docs/ZABBIX-KEYS.md, "unmanaged-files"). The agent says what a listed path is by its
-- properties: 'own-script' (a small shell or Python script in /usr/local/bin|sbin), 'compose-stack' (a folder with a Compose
-- file) or 'data-dir' (a data folder without any program). '' = unknown, the default. A class is no finding. A classified
-- path stays in the list, with its class shown, and is not counted as unknown software.
ALTER TABLE unmanaged ADD COLUMN class TEXT NOT NULL DEFAULT '';
DROP VIEW unmanaged_all;
CREATE VIEW unmanaged_all(host, kind, path, class) AS
  SELECT host, kind, path, class FROM unmanaged
  UNION ALL
  SELECT host, 'kmod', name, '' FROM kmod_modules WHERE out_of_tree=1;

-- Git checkouts as software modules (docs/SOFTWARE-MODULES.md). commit_date is the date of the HEAD commit that the agent
-- reports (the version of a checkout without a tag). module_repo is "owner/name" when the origin is a GitHub repository and
-- the checkout has a tag or a commit date, else '' (no module). It is set when the list is stored.
ALTER TABLE git_checkouts ADD COLUMN commit_date TEXT NOT NULL DEFAULT '';
ALTER TABLE git_checkouts ADD COLUMN module_repo TEXT NOT NULL DEFAULT '';
