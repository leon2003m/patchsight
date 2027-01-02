-- How a finding can be attacked and what it does, derived from Trivy's CVSS
-- vectors and CWE ids. Old rows read 'unknown' until the next scan rewrites
-- them. remote_unauth = attack vector network and no privileges required.
ALTER TABLE findings ADD COLUMN attack_vector    TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE findings ADD COLUMN priv_required    TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE findings ADD COLUMN user_interaction TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE findings ADD COLUMN impact           TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE findings ADD COLUMN remote_unauth    INTEGER NOT NULL DEFAULT 0;

-- Valid IP addresses of a host's Zabbix interfaces (canonical text form), for
-- the subnet filter. Replaced with the snapshot; a host without a row has no
-- known IP.
CREATE TABLE host_ips (
  host TEXT NOT NULL REFERENCES hosts(name) ON DELETE CASCADE,
  ip   TEXT NOT NULL,
  PRIMARY KEY (host, ip)
) STRICT;
