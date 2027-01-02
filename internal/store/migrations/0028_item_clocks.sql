-- Zabbix clocks of the checked items of a host (other than the package list,
-- which has hosts.packages_at). The read-time age check (store.ageStale) marks
-- an item stale when its clock is older than MaxItemAge or in the future.
CREATE TABLE host_item_clocks (
  host TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
  item TEXT NOT NULL,
  at   TEXT NOT NULL,
  PRIMARY KEY (host, item)
);
