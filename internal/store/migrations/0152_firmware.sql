-- Firmware inventory (docs/FIRMWARE.md): the firmware versions each physical host reports in the Zabbix
-- item patchsight.firmware (system BIOS/UEFI, BMC, NICs, disks, fwupd devices).
--   firmware_hosts    one row per host that has sent the item, or has an item that is no longer usable.
--                     status: ok (current data) | virtual (a VM: no firmware, not flagged) | gap (no usable data now:
--                     the host is NOT covered, never "up to date"). Hosts with no row never sent the item: also not covered.
--   firmware_items    the components of the host as last reported.
--   firmware_changes  history: every first sight, version change and removal of a component, so that
--                     "when was firmware X updated on host Y" can be answered.
-- vendor, model and version are kept as the host reports them: the seam for matching hardware CPEs.

CREATE TABLE firmware_hosts (
  host           TEXT PRIMARY KEY,
  status         TEXT NOT NULL,              -- ok | virtual | gap
  reason         TEXT NOT NULL DEFAULT '',   -- why the host has no usable data (gap)
  virt           TEXT NOT NULL DEFAULT '',   -- hypervisor type of a virtual host
  generated      TEXT NOT NULL DEFAULT '',   -- time of the scan on the host
  updated_at     TEXT NOT NULL,
  sys_vendor     TEXT NOT NULL DEFAULT '',
  sys_product    TEXT NOT NULL DEFAULT '',
  errors         TEXT NOT NULL DEFAULT '[]'  -- JSON list: parts of the scan that failed on the host
);

CREATE TABLE firmware_items (
  host       TEXT NOT NULL,
  kind       TEXT NOT NULL,                  -- bios | bmc | nic | disk | fwupd
  id         TEXT NOT NULL,                  -- unique per host and kind
  name       TEXT NOT NULL,
  vendor     TEXT NOT NULL DEFAULT '',
  model      TEXT NOT NULL DEFAULT '',
  version    TEXT NOT NULL,
  date       TEXT NOT NULL DEFAULT '',
  source     TEXT NOT NULL DEFAULT '',
  guids      TEXT NOT NULL DEFAULT '',       -- space separated, fwupd only
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  PRIMARY KEY (host, kind, id)
) WITHOUT ROWID;
CREATE INDEX firmware_items_vendor  ON firmware_items(vendor COLLATE NOCASE, model COLLATE NOCASE, version, host);
CREATE INDEX firmware_items_version ON firmware_items(version, host);

CREATE TABLE firmware_changes (
  id           INTEGER PRIMARY KEY,
  host         TEXT NOT NULL,
  kind         TEXT NOT NULL,
  item_id      TEXT NOT NULL,
  name         TEXT NOT NULL,
  vendor       TEXT NOT NULL DEFAULT '',
  model        TEXT NOT NULL DEFAULT '',
  old_version  TEXT NOT NULL DEFAULT '',     -- '' = first seen
  new_version  TEXT NOT NULL DEFAULT '',     -- '' = removed
  observed_at  TEXT NOT NULL
);
CREATE INDEX firmware_changes_host ON firmware_changes(host, observed_at DESC, id DESC);
CREATE INDEX firmware_changes_time ON firmware_changes(observed_at DESC, id DESC);
