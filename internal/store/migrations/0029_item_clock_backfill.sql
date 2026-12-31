-- The item names below are the old patchwarden.* keys (legacy name, remove after migration): hosts
-- stored before the rename were collected under them.
-- Hosts stored before 0028 have no item clocks, so the read-time age check
-- would never age their coverage items. Date every coverage item of those
-- hosts at the snapshot time: the next good refresh replaces the rows, and a
-- refresh that keeps failing turns them stale after MaxItemAge.
INSERT OR IGNORE INTO host_item_clocks(host, item, at)
SELECT h.name, k.item, h.updated_at
FROM hosts h
CROSS JOIN (
  SELECT 'patchwarden.dpkg.origin' AS item
  UNION ALL SELECT 'patchwarden.unmanaged.files'
  UNION ALL SELECT 'patchwarden.unmanaged.procs'
  UNION ALL SELECT 'patchwarden.lang'
  UNION ALL SELECT 'patchwarden.docker.containers'
  UNION ALL SELECT 'patchwarden.reboot.required'
  UNION ALL SELECT 'system.sw.os.get'
) k
WHERE NOT EXISTS (SELECT 1 FROM host_item_clocks c WHERE c.host = h.name);
