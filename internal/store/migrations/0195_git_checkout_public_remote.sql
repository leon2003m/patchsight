-- public_remote is 1 when the origin of the checkout is a public-form GitHub URL (https://github.com/<owner>/<repo>, without
-- user or password). Only such a repository name may be sent to api.github.com (docs/SOFTWARE-MODULES.md, "Git checkouts").
-- 0 is the default, also for the rows stored before: the next collection sets it.
ALTER TABLE git_checkouts ADD COLUMN public_remote INTEGER NOT NULL DEFAULT 0;
