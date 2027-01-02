-- project_links: the private repositories of own projects ([project_repos], docs/CONFIG.md) and the hosts that run
-- them, with the dependencies read from the lock files. The vulnerability scan adds deps to the language packages of
-- the host; scanned_digest = digest says that the stored findings include them.
CREATE TABLE project_links (
    host TEXT NOT NULL,
    repo TEXT NOT NULL,               -- owner/name
    path TEXT NOT NULL,               -- checkout path, configured path or module path
    source TEXT NOT NULL,             -- checkout | config
    head TEXT NOT NULL DEFAULT '',    -- HEAD commit of the checkout
    version TEXT NOT NULL DEFAULT '', -- what the host runs (tag, commit), '' = not known
    want TEXT NOT NULL DEFAULT '',    -- what was asked of the repository; a change reads again
    ref TEXT NOT NULL DEFAULT '',     -- what was read
    note TEXT NOT NULL DEFAULT '',    -- remark on a covered link
    reason TEXT NOT NULL DEFAULT '',  -- why the repository side is not complete ('' = complete)
    files TEXT NOT NULL DEFAULT '[]', -- lock files read
    deps TEXT NOT NULL DEFAULT '[]',
    digest TEXT NOT NULL DEFAULT '',
    scanned_digest TEXT NOT NULL DEFAULT '',
    read_at TEXT NOT NULL DEFAULT '', -- last read attempt
    PRIMARY KEY (host, repo, path)
) STRICT;
