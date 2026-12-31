-- Crypto inventory (docs/CRYPTO-EXPOSURE.md): what algorithms the fleet exposes on the network.
-- One endpoint = one (owner, ip, port, protocol, sni). One observation = one normalized
-- (category, algorithm, param) the endpoint offered. History: first_seen / last_seen / gone_at.
-- severity, rank, rule, reason and tags come from the crypto policy and are re-evaluated when the
-- policy changes (no rescan); the endpoint and host verdicts are derived from them.

CREATE TABLE crypto_endpoints (
  id         INTEGER PRIMARY KEY,
  owner_kind TEXT NOT NULL,            -- host | asset | target
  owner      TEXT NOT NULL,            -- host name, asset id or the target text
  ip         TEXT NOT NULL,            -- address probed (or the host name of an asset/target)
  port       INTEGER NOT NULL,
  protocol   TEXT NOT NULL,            -- tls | ssh | starttls-<proto> (smtp, imap, ...)
  sni        TEXT NOT NULL DEFAULT '',
  status     TEXT NOT NULL,            -- ok | error | closed
  error      TEXT NOT NULL DEFAULT '',
  notes      TEXT NOT NULL DEFAULT '', -- what the probe could not test (never shown as clean)
  first_seen TEXT NOT NULL,
  last_probe TEXT NOT NULL,
  last_ok    TEXT NOT NULL DEFAULT '',
  verdict    TEXT NOT NULL DEFAULT '', -- HIGH MEDIUM LOW UNKNOWN INFO NONE, '' = closed
  rank       INTEGER NOT NULL DEFAULT 0,
  qv         INTEGER NOT NULL DEFAULT 0, -- 1: has a quantum-vulnerable observation
  pq         INTEGER NOT NULL DEFAULT 0, -- 1: has a post-quantum hybrid key exchange
  top_alg    TEXT NOT NULL DEFAULT '',   -- public key algorithm of the worst key
  top_bits   INTEGER NOT NULL DEFAULT 0,
  rsa_since  TEXT NOT NULL DEFAULT '',   -- first_seen of the oldest active RSA key, '' = none
  flag_since TEXT NOT NULL DEFAULT '',   -- first_seen of the oldest active observation at the verdict's rank
  UNIQUE (owner_kind, owner, ip, port, protocol, sni)
);
CREATE INDEX crypto_ep_owner  ON crypto_endpoints(owner_kind, owner);
CREATE INDEX crypto_ep_rank   ON crypto_endpoints(rank DESC, owner, port, id);
CREATE INDEX crypto_ep_host   ON crypto_endpoints(owner, port, id);
CREATE INDEX crypto_ep_port   ON crypto_endpoints(port, owner, id);
CREATE INDEX crypto_ep_alg    ON crypto_endpoints(top_alg, top_bits, owner, id);
CREATE INDEX crypto_ep_bits   ON crypto_endpoints(top_bits, owner, id);
CREATE INDEX crypto_ep_first  ON crypto_endpoints(first_seen, id);
CREATE INDEX crypto_ep_probe  ON crypto_endpoints(last_probe, id);
CREATE INDEX crypto_ep_proto  ON crypto_endpoints(protocol, rank DESC, owner, id);

CREATE TABLE crypto_obs (
  id          INTEGER PRIMARY KEY,
  endpoint_id INTEGER NOT NULL REFERENCES crypto_endpoints(id) ON DELETE CASCADE,
  category    TEXT NOT NULL,           -- pubkey signature kex cipher mac hash protocol compression
  algorithm   TEXT NOT NULL,           -- normalized, lower case: rsa, ecdsa, ecdhe-x25519, aes128-gcm, tls1.2 ...
  param       TEXT NOT NULL DEFAULT '', -- bits as text for rsa/dsa/dh, curve for ecdsa, else ''
  bits        INTEGER NOT NULL DEFAULT 0,
  fingerprint TEXT NOT NULL DEFAULT '', -- SHA-256 of the key or certificate where there is one
  details     TEXT NOT NULL DEFAULT '', -- JSON, short
  first_seen  TEXT NOT NULL,
  last_seen   TEXT NOT NULL,
  gone_at     TEXT NOT NULL DEFAULT '', -- '' = still offered; else the probe that no longer saw it
  severity    TEXT NOT NULL DEFAULT '',
  rank        INTEGER NOT NULL DEFAULT 0,
  rule        TEXT NOT NULL DEFAULT '',
  reason      TEXT NOT NULL DEFAULT '',
  tags        TEXT NOT NULL DEFAULT '', -- ",quantum-vulnerable,pq-hybrid,"
  UNIQUE (endpoint_id, category, algorithm, param, fingerprint)
);
CREATE INDEX crypto_obs_alg  ON crypto_obs(category, algorithm, param, endpoint_id) WHERE gone_at = '';
CREATE INDEX crypto_obs_ep   ON crypto_obs(endpoint_id, gone_at);
CREATE INDEX crypto_obs_eval ON crypto_obs(category, algorithm, param, bits);

-- One row per probed owner: the host verdict and why it may be UNKNOWN.
CREATE TABLE crypto_hosts (
  owner_kind  TEXT NOT NULL,
  owner       TEXT NOT NULL,
  last_probe  TEXT NOT NULL,
  first_probe TEXT NOT NULL,
  probed      INTEGER NOT NULL DEFAULT 0, -- connections tried (ip x port)
  status      TEXT NOT NULL,              -- ok | no-reachable-port | no-address | public-not-opted-in
  note        TEXT NOT NULL DEFAULT '',
  endpoints   INTEGER NOT NULL DEFAULT 0, -- endpoints that are not closed
  verdict     TEXT NOT NULL,
  rank        INTEGER NOT NULL,
  qv          INTEGER NOT NULL DEFAULT 0,
  pq          INTEGER NOT NULL DEFAULT 0,
  rsa         INTEGER NOT NULL DEFAULT 0, -- endpoints with an active RSA key
  PRIMARY KEY (owner_kind, owner)
) WITHOUT ROWID;
CREATE INDEX crypto_hosts_rank ON crypto_hosts(rank DESC, owner);
CREATE INDEX crypto_hosts_probe ON crypto_hosts(last_probe);

-- Rollup per (category, algorithm, param): rebuilt after a run and after a policy change, so the
-- "who uses X" overview reads a few hundred rows however large the fleet is.
CREATE TABLE crypto_alg_counts (
  category  TEXT NOT NULL,
  algorithm TEXT NOT NULL,
  param     TEXT NOT NULL,
  severity  TEXT NOT NULL,
  rank      INTEGER NOT NULL,
  tags      TEXT NOT NULL,
  endpoints INTEGER NOT NULL,
  hosts     INTEGER NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  PRIMARY KEY (category, algorithm, param)
) WITHOUT ROWID;

CREATE TABLE crypto_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;
