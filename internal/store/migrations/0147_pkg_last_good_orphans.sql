-- pkg_last_good rows may exist only while the host has a package gap. A lang gap that held a composer package
-- left its rows behind after the recovery (the delete knew only pypi and npm). Drop the orphans.
DELETE FROM pkg_last_good WHERE host_id IN (SELECT id FROM hist_hosts WHERE pkg_gap_since IS NULL);
