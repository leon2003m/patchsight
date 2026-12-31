-- main_software_rejected: detected items (git checkout or container) that an admin rejected or removed. They are
-- not counted automatically again. A confirmation deletes the row. No foreign key to hosts, as main_software.
CREATE TABLE main_software_rejected (
  host        TEXT NOT NULL,
  kind        TEXT NOT NULL,
  ref         TEXT NOT NULL,
  rejected_by TEXT NOT NULL,
  rejected_at TEXT NOT NULL,
  PRIMARY KEY (host, kind, ref)
) STRICT;
