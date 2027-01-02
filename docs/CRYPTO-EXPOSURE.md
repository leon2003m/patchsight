# Cryptography inventory

PatchSight can find out which cryptography algorithms your servers offer. It flags the weak ones and the
ones that a quantum computer will break. This feature is off by default.

## Why

Nobody knows yet which algorithm will fail next. RSA is the first worry: quantum resource estimates fall, and
classical factoring records grow. But elliptic curves (ECDSA, ECDH, X25519, Ed25519) fall to the same quantum
attack (Shor). So PatchSight does not look at RSA alone. It records everything a server offers, and a policy
decides what is a problem. You can change the policy at any time.

## Where the data comes from

All data about a host comes from Zabbix. PatchSight does not connect to your hosts to get it.
Each host tests itself and sends the result in one Zabbix item, `patchsight.crypto.host`
(see [ZABBIX-KEYS.md](ZABBIX-KEYS.md), section "crypto").

A root job on the host (`pw-crypto-scan.service`, once a day) does this work. It only reads and it only connects to
ports of its own host:

- **SSH.** It reads the effective server settings with `sshd -T`: key exchange, ciphers, MACs, host key algorithms
  and accepted public key algorithms. It also reads the type and size of each SSH host key.
- **TLS.** It finds every listening TCP port. It tests each port on the host with the openssl of the host
  (`openssl s_client`). It records the protocol versions, the cipher suites, the key exchange groups and the
  certificate chain. Because the host uses its own openssl, it can also test finite-field Diffie-Hellman (DHE suites
  and ffdhe groups) and, with openssl 3.5 or newer, the post-quantum groups.
- **Certificate files.** It reads the certificates that are named in the web server configs (nginx, Apache) and in
  `/etc/letsencrypt/live`.
- **OpenSSL settings.** It reads `openssl.cnf` (`MinProtocol`, `CipherString` with `@SECLEVEL`, and more) and the name of
  the cryptography policy (`/etc/crypto-policies/config`) when there is one.

The test is small and has limits: 40 ports at most, 800 handshakes at most, 200 for one port, and a time limit for
each call. A port that does not speak TLS is not an endpoint. It is only listed in the host note.
The host needs `openssl` and, for SSH, `sshd` and `ssh-keygen`. The job never logs in and never sends application
data.

PatchSight reads the item, and it stores the same observations as before (see "Observations"). The policy, the
verdicts, the re-rating after a rule change and the Zabbix trigger work the same way for all data.

A host is **not covered** (verdict UNKNOWN) when it has no current scan. This is never clean. See "Verdicts".

### How an endpoint looks for host data

Each endpoint has a source: `zabbix-agent` (the host sent it) or `network` (the optional network probe). The
endpoint page shows it.

| What | Address | Port | Protocol |
|---|---|---|---|
| A listening TLS port | the listen address (`*` = all addresses) | the port | `tls`, or `starttls-<protocol>` |
| The SSH server | `*` | the port from `sshd -T` | `ssh` |
| A certificate file | `file` | 0 | `certfile`, the path is in the name field |
| The system openssl | `system` | 0 | `openssl-config` |
| Errors of the scan | `scan` | 0 | `agent-scan` |

The system openssl gets observations for the rules too. `MinProtocol = TLSv1` counts as the protocol `tls1.0`
(HIGH in the default policy). `@SECLEVEL=0` counts as `openssl-seclevel-0` (HIGH) and `@SECLEVEL=1` as
`openssl-seclevel-1` (LOW).

## Optional network probe

The network probe is a legacy source. It is off. It runs only if you set `network_probe = true`. PatchSight then logs a warning, and `patchsight doctor` shows it. When it runs, PatchSight itself opens
network connections to your servers. It does a handshake only. It never logs in. It never sends credentials. It never
sends application data. Use it for things that cannot run the Zabbix agent. Do not use it to replace the item.
The probe will be removed in a later version.

When the probe is off, PatchSight does not keep old probe results as current. At each start it does this:

- A host with a current scan of its own: the old probe endpoints are `closed`. The scan of the host replaces them.
- A host without a current scan of its own: its probe endpoints turn to `error`. The host shows "no agent data".
- An external asset: its probe endpoints turn to `error`. The asset shows that the probe is off.
- Old results of targets, and of assets that are not in the config now, are deleted.

An old HIGH finding of an `error` endpoint stays HIGH. An `error` endpoint is never clean.

Targets:

- every inventoried host, on each of its IP addresses;
- every external asset that has an `address` (see `assets.example.toml`);
- every entry of `[cryptography] targets`, for example your Proxmox nodes.

For a host with a DNS name, PatchSight asks a second time with that name as SNI, because a virtual host can answer
with another certificate.

If both sources are on, a host can have endpoints from both. A result of one source never closes the endpoints of the
other source.

### TLS and STARTTLS

For each TLS endpoint the network probe records:

- the protocol versions the server accepts (TLS 1.0 to 1.3);
- the cipher suites the server accepts (it offers every suite that Go knows, including the insecure ones, and
  removes each suite the server picks, until the server refuses);
- the key exchange groups the server accepts: X25519, P-256, P-384, P-521 and the post-quantum hybrids
  X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024;
- static RSA key exchange (no forward secrecy);
- the certificate chain as sent: public key algorithm and size, signature algorithm, subject, issuer, names,
  expiry date and SHA-256 fingerprint. An RSA intermediate counts as an RSA exposure too.

With `deep = false` PatchSight records only the values of one normal handshake.

STARTTLS ports (mail, LDAP, PostgreSQL, XMPP, FTP) and RDP are upgraded to TLS first. Then the same checks run. If the service does not offer STARTTLS, PatchSight records the protocol `plaintext`. The default policy gives it HIGH, because the traffic is not encrypted.

### SSH

PatchSight reads the algorithm lists that the server sends in the first, unencrypted packet (key exchange,
host key, ciphers, MACs, compression). Then it fetches one host key for each key type and reads its size. The
connection stops at the host key. No login starts.

### Open ports

Each reachable port is stored as an observation of the category `port` (`tcp/443`, with the protocol as the
parameter). No rule uses it by default. You can use it later to rank findings by network exposure.

## Observations

Each fact is stored as a row with a category, an algorithm and a parameter:

| Category | Examples |
|---|---|
| `pubkey` | `rsa` with 2048, `ecdsa` with P-256, `ed25519`, `dsa` |
| `signature` | `sha256-rsa`, `sha1-rsa`, `ecdsa-sha256`, `ssh-rsa`, `rsa-sha2-512` |
| `kex` | `rsa-static`, `ecdhe-x25519`, `ecdhe-p256`, `dh-2048`, `x25519-mlkem768-hybrid` |
| `cipher` | `aes128-gcm`, `chacha20`, `aes256-cbc`, `3des`, `rc4` |
| `mac` | `hmac-sha1`, `hmac-sha256` |
| `protocol` | `tls1.0` to `tls1.3`, `ssh2`, `ssh1` |
| `compression` | `zlib` |
| `port` | `tcp/443` |

PatchSight keeps the first and last time it saw each row. When a probe no longer sees a row, the row gets a
"gone" time and is kept. So you can ask "since when does this host offer this RSA key, and when did it go".

## Verdicts

Every observation gets a severity from the policy. An endpoint gets the worst severity of its observations. A
host (or asset, or target) gets the worst severity of its endpoints.

| Verdict | Meaning |
|---|---|
| HIGH | A known weakness. |
| MEDIUM | Quantum-vulnerable or aging. |
| LOW | Weak mode or hash. |
| INFO | Good news, for example a post-quantum hybrid key exchange. |
| NONE | The endpoint was read and no rule flagged anything. |
| UNKNOWN | Not covered. This is never clean. |

UNKNOWN is the verdict for a host when:

- the host sends no cryptography item, or the item is unusable ("no agent data"; see below);
- no port answered ("no reachable port", network probe only);
- no address is known ("no address");
- the address is public and you did not opt in ("public, not opted in");
- you excluded it;
- a port answered but nothing could be read;
- PatchSight has not probed it yet.

Hosts without a current scan from the host:

- A host that never sent the item is "not probed yet". It is counted as UNKNOWN. It has no row in the host list.
- A host whose item is unsupported (the agent script failed), unreadable, too old (older than `agent_max_age`) or
  dated in the future gets the status `no-agent-data` and the reason. Its earlier endpoints stay, but they turn
  to `error`. An old HIGH observation stays HIGH.
- A host scan with a part that failed (for example `sshd -T` did not work, or `openssl` is missing) has an endpoint
  of the type `agent-scan` or `openssl-config` with the status `error`. The host is at least UNKNOWN.

A port that answered but could not be read is an endpoint with the status `error`. If it still has an old HIGH
observation, the endpoint stays HIGH.

### Default policy

HIGH:

- RSA key below 2048 bits;
- DSA keys and DSA signatures;
- Diffie-Hellman group below 2048 bits;
- static RSA key exchange (TLS_RSA_WITH_*);
- RC4, DES, 3DES, NULL, export and anonymous suites;
- MD5 and SHA-1 signatures, `ssh-rsa` (RSA with SHA-1);
- TLS 1.0, TLS 1.1, SSL, SSH protocol 1 (also a banner `SSH-1.99`).

MEDIUM (tag `quantum-vulnerable`):

- RSA of any size from 2048 up, and RSA of unknown size;
- ECDSA, Ed25519, ECDH and X25519 keys, signatures and key exchanges;
- finite-field Diffie-Hellman of 2048 bits or more.

LOW: CBC cipher suites, HMAC-SHA-1.

INFO: post-quantum hybrid key exchange (tag `pq-hybrid`).

Almost every host is MEDIUM, because almost every server uses ECDHE. That is by design. The status API and
Zabbix have no trigger on MEDIUM.

### Your own rules

Add `[[cryptography.rule]]` blocks to the config. Your rules are checked before the shipped rules. The first match wins.

```toml
[[cryptography.rule]]
id        = "p256-high"
category  = "pubkey"
algorithm = "ecdsa"
param     = "P-256"
severity  = "HIGH"
reason    = "owner decision"
tags      = ["quantum-vulnerable"]
```

Keys of a rule:

| Key | Meaning |
|---|---|
| `id` | Name of the rule. |
| `category` | `pubkey`, `signature`, `kex`, `cipher`, `mac`, `hash`, `protocol`, `compression` or `port`. |
| `algorithm` | Pattern with `*` and `?`, not case-sensitive. Empty means any. |
| `param` | Pattern for the key size or the curve. Empty means any. |
| `min_bits`, `max_bits` | Bounds on the key size. 0 means no bound. A bound only matches a known size. |
| `severity` | `HIGH`, `MEDIUM`, `LOW` or `INFO`. |
| `reason` | Short text for the UI. |
| `tags` | For example `quantum-vulnerable`, `pq-hybrid`. |

Set `replace_default_rules = true` to use only your rules.

When the rules change, PatchSight re-rates all stored observations at the next start. It does not scan again.

## Config

All keys are in `config.example.toml`, section `[cryptography]`.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Switch the feature on. PatchSight then reads the Zabbix item `patchsight.crypto.host`. |
| `agent_max_age` | 72h | A host scan older than this makes the host not covered. 24h to 720h. |
| `network_probe` | not set (off) | `true` turns the probe on and logs a warning. PatchSight then probes from its server over the network. Not set or `false`: off. The keys below (ports, `targets`, `deep`, `concurrency`, `timeout`, `interval`, `jitter`, `probe_public`, `public_include`, `exclude`) apply only to the network probe. `targets` without `network_probe = true` is an error. |
| `tls_ports` | 443, 8443, 636, 993, 995, 465, 5986, 3269, 8006, 8007 | Ports with TLS at once. |
| `starttls_ports` | 25, 587 (smtp), 143 (imap), 110 (pop3), 21 (ftp), 389 (ldap), 5432 (postgres), 5222 (xmpp), 3389 (rdp) | `"port=protocol"` entries. |
| `ssh_ports` | 22 | SSH ports. |
| `targets` | none | Extra targets: `"name=host[:port][/proto]"`. No port means all ports above. |
| `deep` | `true` | Test every version, suite and group. `false` = negotiated values only. |
| `concurrency` | 16 | Parallel connections, 1 to 256. |
| `timeout` | 5s | Limit of one connection, 1s to 60s. |
| `interval` | 24h | Time between runs, 1h to 168h. |
| `jitter` | 10m | Random extra delay per run. |
| `probe_public` | `false` | Probe public addresses too. |
| `public_include` | none | Public names or CIDRs that may be probed anyway. |
| `exclude` | none | Names or CIDRs that are never probed. |
| `replace_default_rules` | `false` | Use only your rules. |

A target can be `tls`, `ssh` or a STARTTLS protocol, written after a slash: `mail=mail.example.test:25/smtp`.
Without a protocol, PatchSight takes it from the port. An external asset gets the key `address` in the assets
file, with the same form: `host[:port][/proto]`.

Only private, loopback, link-local and carrier-grade NAT addresses are probed by default. A public address is
stored as UNKNOWN with the reason "public, not opted in".

Upgrade note: in older versions the probe ran when `network_probe` was not set. Now it does not run. If you still need it, set `network_probe = true`. If your config has `targets`, set `network_probe = true` or remove `targets`. If you do not, PatchSight does not start.

## Network needs

For the data from the Zabbix item, PatchSight needs no network access to your hosts. It needs only the Zabbix API.
The hosts need the template item `patchsight.crypto.host`, the user parameter and the timer on the host
(`install.sh --crypto-scan`, or the playbook variable `pw_crypto_scan=true`).

Only for the network probe: PatchSight must reach your servers on the ports above. Open them from the PatchSight host (firewall, security
groups). If a port is filtered, the result is a timeout. PatchSight then keeps an earlier result as "unknown now"
and does not call it clean. A host with no reachable port is UNKNOWN.

Load: with `deep = true`, one TLS endpoint costs about 30 short handshakes. Lower `concurrency` or set
`deep = false` for a very large fleet.

## Where you see it

- The web UI has a cryptography view (hosts, endpoints, algorithms, history).
- The status API has a `crypto` object (the name of the JSON key does not change), and Zabbix has items and one trigger: `HIGH > 0`
  (see [ZABBIX-KEYS.md](ZABBIX-KEYS.md)).
- `patchsight doctor` has a `cryptography` check: off is OK, on but never run is a warning, and then it shows the age of
  the last run and the counts. A host that runs but has no usable result is a warning. A host that is offline
  (no report for over 24 hours) or excluded by `exclude` is listed as such and gives no warning.

## Limits

PatchSight is honest about what it does not see:

- Host data: the host tests its ports without a server name (SNI). A virtual host can show another certificate
  when a client sends a name. The host openssl decides what it can test: an old openssl cannot test the post-quantum
  groups, and a build without SSL 3 or TLS 1.0 cannot test those versions. The scan lists them in the note of the
  endpoint.
- Host data: a port that listens on one address only is tested on that address. A service behind a local firewall rule
  that blocks the host itself is not seen. A port that does not speak TLS is not an endpoint. The scan runs once a day.
- Host data: only listening TCP ports are tested (not UDP, not QUIC). The scan reads at most 40 ports and 30 certificate
  files.
- Network probe: Go cannot test finite-field Diffie-Hellman (DHE suites, ffdhe groups). A server that offers only DHE shows
  as a handshake that failed, and the note on the endpoint says so. The host scan does not have this limit.
- Network probe: for TLS 1.3 Go cannot choose the cipher suite. PatchSight records only the one the server picks.
- Only the names the server sends in its first packet are known for SSH algorithm lists. A server can still
  refuse a listed algorithm later.
- The network probe tests only the configured ports. A service on another port is not seen.
- Container image keys, keys on disk, VPN and wireless are not covered.
- A host that is behind a load balancer shows the load balancer.
- The TLS chain is the chain the server sends. A root that the server does not send is not seen. A signature
  by an RSA issuer is seen, but the issuer key size is not.
- If a STARTTLS or RDP dialogue fails, the endpoint is `error` (UNKNOWN), not clean.

## Web pages

The cryptography scanner records which algorithms the TLS and SSH endpoints of the hosts offer, and a policy rates each one. These pages show the result. They exist only when `[cryptography] enabled = true`. When it is off, the pages answer 404 and the Cryptography menu entry, the start page tile and the host page card are not shown. All pages need the viewer role. A user of a tenant sees only the endpoints of the hosts of that tenant.

The verdict words are the ones in the section "Verdicts" above. The word is always on the chip; the colour and the border only add to it. An observation that no rule rates shows as UNRATED. A host that was probed but gave no readable endpoint, and a host that was not probed yet, are both UNKNOWN: not covered, never clean.

### Overview: `/cryptography`

The page has four parts.

1. **Endpoints by verdict.** One tile for each verdict, with the number of endpoints. One more tile counts the endpoints that are quantum-vulnerable and offer no post-quantum hybrid key exchange. A tile opens the endpoint list with that filter. A line below the tiles counts the hosts that are not covered.
2. **Algorithms in use.** One row for each category, algorithm and parameter, with the number of endpoints and hosts. A click on the algorithm opens the endpoint list filtered by it.
3. **Endpoints.** The columns are host, port, protocol, worst verdict, key (algorithm and size), key exchange and last scan. The filters are verdict, category, algorithm, parameter and host name (part of the name), and the quantum-vulnerable switch. The port opens the endpoint page. The host opens the host page.
4. **Hosts not covered.** A folded list of the hosts with the verdict UNKNOWN and the reason.

Both tables sort on the server over all rows and have a selector for the number of rows on a page. The table parameters have the prefixes `e_` (endpoints) and `a_` (algorithms), so that each table keeps its own sort and page.

The sub-navigation has two entries: Endpoints (`/cryptography`) and Libraries (`/cryptography/libraries`).

### Endpoint page: `/cryptography/endpoints/{id}`

The page shows the facts of one endpoint (address, port, protocol, name, status, first and last scan) and all its observations with verdict, reason, rule and tags. A list of more than 12 observations is folded. Observations that the endpoint no longer offers are in a separate folded table. An endpoint that the last scan could not read says so: the observations are from earlier scans.

### Host page and start page

The overview of a host has a **Cryptography** card. It lists the endpoints of the host with the worst verdict and the key, and links to the endpoint pages. When the scanner has data for other hosts but not for this host, the card says that the host is not covered. When the scanner has no data at all, the card is not shown.

The start page has a **Cryptography inventory** tile with the number of HIGH endpoints and the number of quantum-vulnerable endpoints without a post-quantum key exchange. It links to `/cryptography`. It is not shown when the scanner has no data.
