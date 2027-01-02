-- Kernel modules and NIC drivers (docs/KMOD.md): what each host reports in the Zabbix item patchsight.kmod.
--   kmod_hosts    one row per host that has sent the item. reason is '' when the data is current; else the host
--                 has no usable data now and is NOT covered, never "clean". The module rows of such a host are gone.
--   kmod_modules  the loaded modules. out_of_tree = 1: built outside the kernel tree and owned by no package, so
--                 no CVE scan covers it (it shows as "not scanned" on the host, until an admin confirms the product).
--   kmod_dkms     the DKMS builds of the host ("dkms status").
--   kmod_nics     the driver module bound to each network interface.
-- unmanaged_all is the view that the confirmations of unmanaged software work on: the unmanaged files and
-- programs, and the out-of-tree kernel modules (kind 'kmod', path = module name).

CREATE TABLE kmod_hosts (
  host       TEXT PRIMARY KEY,
  reason     TEXT NOT NULL DEFAULT '',
  generated  TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  errors     TEXT NOT NULL DEFAULT '[]'
) STRICT;

CREATE TABLE kmod_modules (
  host       TEXT NOT NULL,
  name       TEXT NOT NULL,
  version    TEXT NOT NULL DEFAULT '',
  srcversion TEXT NOT NULL DEFAULT '',
  vermagic   TEXT NOT NULL DEFAULT '',
  path       TEXT NOT NULL DEFAULT '',
  taint      TEXT NOT NULL DEFAULT '',
  owner      TEXT NOT NULL DEFAULT '',
  out_of_tree INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (host, name)
) WITHOUT ROWID, STRICT;
CREATE INDEX kmod_modules_oot ON kmod_modules(host) WHERE out_of_tree=1;

CREATE TABLE kmod_dkms (
  host    TEXT NOT NULL,
  name    TEXT NOT NULL,
  version TEXT NOT NULL,
  kernel  TEXT NOT NULL DEFAULT '',
  arch    TEXT NOT NULL DEFAULT '',
  state   TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX kmod_dkms_host ON kmod_dkms(host);

CREATE TABLE kmod_nics (
  host    TEXT NOT NULL,
  iface   TEXT NOT NULL,
  driver  TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (host, iface)
) WITHOUT ROWID, STRICT;

CREATE VIEW unmanaged_all(host, kind, path) AS
  SELECT host, kind, path FROM unmanaged
  UNION ALL
  SELECT host, 'kmod', name FROM kmod_modules WHERE out_of_tree=1;
