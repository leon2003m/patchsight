# PatchSight patch history: recommended design

Basis: main 49f2030, read from code (`store.go` ReplaceSnapshot, `findings.go` saveScan, `images.go` SaveImageScanSource, migrations 0044-0047, docs/SCALE-DESIGN.md section 2b). Nothing was run; every size and timing below is an estimate to be confirmed by the bench step (H6).

## 0. Decisions in one place

1. **Interval tables, not an event log.** One row per finding life (open interval), one per container deployment (interval), one per package change (point with a time window). "State on date D" is then a range predicate on an index, never a replay.
2. **Capture diffs against the open history rows, not against the current-state tables.** The hooks receive (old, new) per host or digest, so they work with today's full-replace imports and are reused unchanged by the planned diff import (SCALE-DESIGN steps 3-4), which already has the delta in hand.
3. **Mass events are one row, never a fan-out.** Host gone, digest retired, scan coverage lost and inventory gaps are recorded on the host or digest row and applied as a read-time bound. Lives are not closed and reopened in bulk.
4. **Images: facts per digest, deployments per container.** `image_life` is per (digest, CVE, package); `container_deploy` is per (host, container) interval. "Fixed in container C" is derived at read time from the deployment sequence. No history row is multiplied by containers.
5. **Compact keys.** History tables use integer `host_id` / `digest_id` (dimension tables) and integer unix seconds. A 71-byte digest or a host name is never repeated in a multi-million-row index. Tenant change and host rename are a one-row update.
6. **Two notions of "open on D" are both stored:** *known* (the scanner showed it: `opened_at <= D < closed_at`) and *exposed* (the vulnerable version was installed: `present_since <= D < fixed_to`). After an incident the second is the real question.
7. **A fixed finding always closes its life; a returning one opens a new row** (flag `reopened`). The SCALE-DESIGN idea "reopen the same row within 7 days" is dropped: it erases the evidence that the tool did not show the finding in between.

## 1. Data model

All in the main database file, one migration (number assigned at merge; the parallel container redesign also adds one). All tables `STRICT`. Times are `INTEGER` unix seconds UTC, `day` is `unixepoch/86400`.

### Dimensions

```sql
CREATE TABLE hist_hosts (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, zabbix_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL DEFAULT '',   -- copy of hosts.tenant_id, same transaction; kept after the host is gone
  first_seen INTEGER NOT NULL, gone_at INTEGER,          -- gone_at: read-time end of every open life
  pkg_hash TEXT NOT NULL DEFAULT '', lang_hash TEXT NOT NULL DEFAULT '', ctr_hash TEXT NOT NULL DEFAULT '',
  pkg_at INTEGER NOT NULL DEFAULT 0,    -- packages_at of the last good list (next window_from)
  pkg_gap_since INTEGER,                -- package item truncated/missing/stale since
  scan_ok_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE hist_digests (
  id INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, repo TEXT NOT NULL,
  first_seen INTEGER NOT NULL, first_scan_at INTEGER, scan_ok_at INTEGER, retired_at INTEGER);
```

`hosts.tenant_id` stays the source of truth. Every history read joins `hist_hosts` and filters `tenant_id` by the scope (`''` and gone hosts of no tenant are readable by the All scope only). History follows the host to its new tenant; the move itself is a `host_events` row. A host name that comes back with a different, non-empty `zabbix_id` is a different host: the old `hist_hosts` row is retired (`gone_at` set, renamed `<name>#<id>`) and a new row starts, so the history does not pass to the new host. The tenant-changed event shows the tenant ids to a global scope only.

### Package change log

```sql
CREATE TABLE pkg_changes (
  id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL,
  kind TEXT NOT NULL,                   -- os | pypi | npm
  name TEXT NOT NULL, arch TEXT NOT NULL, source_name TEXT NOT NULL,
  old_version TEXT NOT NULL, new_version TEXT NOT NULL,   -- '' = installed / removed
  observed_at INTEGER NOT NULL,         -- the refresh that saw it
  window_from INTEGER NOT NULL, window_to INTEGER NOT NULL, -- Zabbix clock of the previous / this list
  exact_at INTEGER,                     -- NULL until a dpkg.log source exists (open owner decision)
  approval_id INTEGER NOT NULL DEFAULT 0,
  link INTEGER NOT NULL DEFAULT 0,      -- 0 outside PatchSight, 1 run overlaps window, 2 and package is a proposal target
  after_gap INTEGER NOT NULL DEFAULT 0, -- window spans an inventory gap
  fixed_count INTEGER NOT NULL DEFAULT 0); -- lives closed by this change (kept in the closing transaction)
CREATE INDEX pkg_changes_host ON pkg_changes(host_id, observed_at);
CREATE INDEX pkg_changes_name ON pkg_changes(name, observed_at, host_id);
CREATE INDEX pkg_changes_time ON pkg_changes(observed_at, name, host_id);   -- weekly fleet rollup, covering
CREATE TABLE pkg_last_good (host_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, arch TEXT NOT NULL,
  version TEXT NOT NULL, source_name TEXT NOT NULL, PRIMARY KEY(host_id, kind, name, arch)) WITHOUT ROWID;
  -- only for hosts currently in a package gap (see 2.1); empty otherwise
CREATE TABLE host_events (
  id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL, at INTEGER NOT NULL, until_at INTEGER,
  kind TEXT NOT NULL,  -- baseline | gap_inventory | gap_scan | gone | returned | renamed | tenant | reboot_on | reboot_off | os | rollout
  a TEXT NOT NULL DEFAULT '', b TEXT NOT NULL DEFAULT '', approval_id INTEGER NOT NULL DEFAULT 0);
CREATE INDEX host_events_host ON host_events(host_id, at);
CREATE INDEX host_events_open_gap ON host_events(kind, at) WHERE until_at IS NULL AND kind LIKE 'gap_%';
```

### Finding lifecycle (hosts)

Grain: (host, ecosystem, vuln_id, source package `gs`), i.e. `finding_groups` without the version. An upgrade to a still-vulnerable version continues the life.

```sql
CREATE TABLE finding_life (
  id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL,
  ecosystem TEXT NOT NULL, vuln_id TEXT NOT NULL, gs TEXT NOT NULL,
  pkg TEXT NOT NULL, installed TEXT NOT NULL,          -- representative binary, last vulnerable version seen
  sevrank INTEGER NOT NULL, tier_rank INTEGER NOT NULL,
  tier_at INTEGER NOT NULL,             -- when the current tier was entered (SLA restart on escalation)
  fixed_version TEXT NOT NULL,
  fix_at INTEGER,                       -- when a fix first existed; NULL = no fix (never overdue)
  opened_at INTEGER NOT NULL,           -- scan that first showed it
  opened_after INTEGER NOT NULL,        -- previous good scan: it appeared between the two (0 = baseline)
  present_since INTEGER NOT NULL,       -- vulnerable version installed since (0 = before recording began)
  closed_at INTEGER, closed_after INTEGER,             -- scan that no longer showed it / the good scan before
  reason INTEGER,                       -- 1 fixed 2 removed 3 db_change 4 host_gone
  pkg_change_id INTEGER, approval_id INTEGER NOT NULL DEFAULT 0,
  fixed_to INTEGER,                     -- copy of the fixing change's exact_at or window_to (end of exposure)
  flags INTEGER NOT NULL DEFAULT 0);    -- 1 backfilled, 2 reopened, 4 fix_at approximate
CREATE UNIQUE INDEX fl_open     ON finding_life(host_id, ecosystem, vuln_id, gs) WHERE closed_at IS NULL;
CREATE INDEX fl_host_opened     ON finding_life(host_id, opened_at);
CREATE INDEX fl_host_closed     ON finding_life(host_id, closed_at) WHERE closed_at IS NOT NULL;
CREATE INDEX fl_vuln            ON finding_life(vuln_id, opened_at, closed_at, host_id);
CREATE INDEX fl_change          ON finding_life(pkg_change_id) WHERE pkg_change_id IS NOT NULL;
```

Close reasons: `fixed` (a package change of that source exists since the previous good scan), `removed` (package gone), `db_change` (same installed version, the advisory changed: not a remediation, excluded from MTTR), `host_gone` (written only by the sweeper after the grace period). An assessment never closes a life.

SLA support, directly: clock start = `max(fix_at, tier_at, KEV start)`; pause intervals come from the existing `assessments` rows (created_at, expires_at); `reopened` lives inherit `fix_at`, and `tier_at` when the tier is the same. KEV is per CVE, not per life:

```sql
CREATE TABLE cve_flag_history (vuln_id TEXT NOT NULL, flag TEXT NOT NULL, from_at INTEGER NOT NULL, to_at INTEGER,
  PRIMARY KEY(vuln_id, flag, from_at)) WITHOUT ROWID;   -- flag: kev (later: epss_floor)
```

### Images

```sql
CREATE TABLE image_life (
  id INTEGER PRIMARY KEY, digest_id INTEGER NOT NULL,
  vuln_id TEXT NOT NULL, pkg TEXT NOT NULL, installed TEXT NOT NULL,
  sevrank INTEGER NOT NULL, tier_rank INTEGER NOT NULL, tier_at INTEGER NOT NULL,
  fixed_version TEXT NOT NULL, fix_at INTEGER,
  opened_at INTEGER NOT NULL, initial INTEGER NOT NULL, -- 1 = in the digest's first scan
  closed_at INTEGER, reason INTEGER);                   -- only 3 db_change; retirement is hist_digests.retired_at
CREATE UNIQUE INDEX il_open ON image_life(digest_id, vuln_id, pkg) WHERE closed_at IS NULL;
CREATE INDEX il_digest ON image_life(digest_id, vuln_id);
CREATE INDEX il_vuln   ON image_life(vuln_id, digest_id, opened_at, closed_at);
CREATE TABLE container_deploy (
  id INTEGER PRIMARY KEY, host_id INTEGER NOT NULL, container TEXT NOT NULL, digest_id INTEGER NOT NULL,
  image_ref TEXT NOT NULL,
  from_at INTEGER NOT NULL, from_after INTEGER NOT NULL,  -- seen at / previous good docker list (0 = baseline)
  to_at INTEGER, to_after INTEGER,
  prev_digest_id INTEGER);              -- the digest this container ran before (0 = new container)
CREATE UNIQUE INDEX cd_open ON container_deploy(host_id, container) WHERE to_at IS NULL;
CREATE INDEX cd_host   ON container_deploy(host_id, from_at);
CREATE INDEX cd_digest ON container_deploy(digest_id, from_at);
CREATE TABLE image_transitions (from_digest_id INTEGER NOT NULL, to_digest_id INTEGER NOT NULL,
  fixed INTEGER NOT NULL, introduced INTEGER NOT NULL, computed_at INTEGER NOT NULL,
  PRIMARY KEY(from_digest_id, to_digest_id)) WITHOUT ROWID;   -- one row per distinct pair, not per container
```

### Daily snapshots and activity

```sql
CREATE TABLE daily_counts (day INTEGER, sc TEXT, loc INTEGER, tier_rank INTEGER, sevrank INTEGER, hasfix INTEGER, n INTEGER NOT NULL,
  PRIMARY KEY(sc, day, loc, tier_rank, sevrank, hasfix)) WITHOUT ROWID;          -- sc '*' or tenant; from count_rollup
CREATE TABLE daily_host_counts (day INTEGER, host_id INTEGER, loc INTEGER, tier_rank INTEGER, sevrank INTEGER, hasfix INTEGER, n INTEGER NOT NULL,
  PRIMARY KEY(day, host_id, loc, tier_rank, sevrank, hasfix)) WITHOUT ROWID;
CREATE TABLE daily_host_activity (day INTEGER, host_id INTEGER, pkg_changed INTEGER NOT NULL DEFAULT 0,
  opened INTEGER NOT NULL DEFAULT 0, fixed INTEGER NOT NULL DEFAULT 0, removed INTEGER NOT NULL DEFAULT 0,
  db_closed INTEGER NOT NULL DEFAULT 0, deploys INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(day, host_id)) WITHOUT ROWID;   -- upserted in the transaction that writes the event
CREATE TABLE history_state (k TEXT PRIMARY KEY, v TEXT NOT NULL) STRICT;  -- recording_since, last_snapshot_day, backfill marks
```

`opened` and `fixed` count one per (host, CVE) episode, not one per row. A CVE on a host is open while any of its rows is open. When rows end the episode in the same second, it counts as fixed if at least one of them closed as fixed, in any row order. Migrations 0066 and 0069 recompute the counters from `finding_life`. They only cover the days that `finding_life` still has: if an old open row outlives the retention, the counters of the days between that row and the retention limit are set to zero and not rebuilt, because the closed rows of those days are already pruned. No such data exists yet.

The per-host container counts must come from whatever per-host count source the container redesign exposes (digest facts times multiplicity), never from `container_findings`.

### Size at scale (assumptions: 100 lives opened and 100 closed per host and month; 40 package changes per host and week; 600 digests, half replaced per month at ~1,400 findings each)

| table | base rows | rows / month | MB / month (with indexes) |
|---|---|---|---|
| `finding_life` | 400k open (~130 MB) | ~50k new | ~15 |
| `image_life` | 830k open (~130 MB) | ~420k (new digests) | ~65 |
| `pkg_changes` | 0 | ~87k | ~17 |
| `daily_host_counts` | 0 | ~225k | ~6 |
| deploys, events, activity, daily_counts, transitions | small | ~20k | ~2 |

About 105 MB per month, 1.3 GB per year. `image_life` is the dominant term and the one to measure first.

**Retention (config `[history]`, recommended defaults):** `pkg_changes`, `host_events`, `container_deploy`, `daily_counts`, `daily_host_activity`, `cve_flag_history`: forever (about 250 MB per year). Closed `finding_life` and the `image_life` of retired digests: 24 months (`retain_findings`), giving a steady state near 2.7 GB of history. `daily_host_counts`: daily for 13 months, then Mondays only. Setting `retain_findings` to 13 months roughly halves the total. A nightly prune deletes at most 5,000 rows per transaction.

**Churn limits:** the package list comes from the monitored host, so the capture has a per-host daily limit instead of an age-based deletion. A host with `max_pkg_changes_per_host_day` (default 10000) change rows on one UTC day gets an inventory gap and one `churn_limit` event instead of more rows. The first list of the next day closes the gap with the net diff (`after_gap=1`). A diff that starts below the limit is always written in full. Reboot flag and OS events have their own limit (`max_state_events_per_host_day`, default 50): more flips update the last event of the day. See docs/CONFIG.md, "Churn limits".

## 2. Capture

One hook per import path, each in its own file, each called once inside the existing write transaction. Hooks write nothing when nothing changed.

### 2.1 ReplaceSnapshot (packages, containers, host events)

Before `DELETE FROM hosts`:

1. Hash each incoming host's package list, lang list and container list in Go and compare with `hist_hosts.{pkg,lang,ctr}_hash` (one 500-row read).
2. Only for hosts whose hash differs: read the old rows of that host through `packages_host` (about 2,000 rows), diff in Go, insert `pkg_changes`, bump `daily_host_activity`. Typical cycle: 0-5 hosts.
3. Window: `window_from = hist_hosts.pkg_at`, `window_to = PackagesAt` (fallback: previous and current refresh time). The UI always says "between A and B" unless `exact_at` is set.
4. Run link: an approval of that host whose run interval (approval creation to `task_finished_at` plus one poll interval) overlaps the window sets `approval_id`; `link=2` when the package is also in the proposal's targets.
5. Guards. A new host: one `baseline` event with counts, no "installs". Package item in `Truncated`/`Stale` (the collector then delivers an empty or cut list, `collector.go:635-653`): open one `gap_inventory` event, set `pkg_gap_since`, copy the old list to `pkg_last_good` (only then, about 2,000 rows), write no diff and keep `pkg_hash`. Recovery: diff against `pkg_last_good`, rows get `after_gap=1` and a window as wide as the gap, close the event, delete the copy. A broken item therefore never logs mass removals, and changes made during a gap are not lost.
6. Containers: same per-host hash; on change close and open `container_deploy` rows (docker item unknown = gap, no closes). A digest with no open deployment gets `retired_at`; one that returns clears it.
7. Host missing from the snapshot: set `gone_at` and one `gone` event; nothing else. Back within `gone_grace` (default 7 days): clear `gone_at`, write `returned`; its lives were never touched and the next scan reconciles them. After the grace the nightly sweeper closes its lives with `host_gone` at `gone_at`, in batches. A Zabbix glitch that returns a partial host list thus costs 2 rows per host.
8. Tenant, rename (same `zabbix_id`, new name), reboot flag and OS version changes: one `host_events` row each.

Budget at 1.5M: unchanged cycle at most +150 ms (hashing 1M package tuples in Go, 0 history rows written); at most +50 ms per changed host.

### 2.2 saveScan (host finding lives)

1. Read the host's open lives through `fl_open` (about 800 rows, biggest host a few thousand), group the incoming findings by (ecosystem, vuln_id, gs), diff in Go.
2. New key: insert, `opened_after = hist_hosts.scan_ok_at`, `present_since` from the latest `pkg_changes` row of that source (one read per host, not per life), `fix_at = now` if a fix exists. A life of the same key closed in the last 7 days sets `reopened` and inherits `fix_at`. It also inherits `tier_at` when the tier is unchanged, because `sla_at` is the later of both: a finding that misses one scan stays overdue, and a tier change restarts the clock. A finding that moves between the scan and NVD by CPE (`os` and `nvd-cpe`) is not `reopened` if the CVE stayed open on the package under the other source since that close.
   - **The SLA clock does not restart on such a move.** The life of the new source takes over the earlier `fix_at` and `tier_at` of the other one (`sla_at` is their maximum), also when the new source rates the finding in another tier or knows no fix. With no fixed version it is not overdue; the clock goes on when a fix is known again. This also holds when the scan gains a fix that makes an overdue `nvd-cpe` finding redundant. The receiving life loses the `fix_inferred` flag, so a later confirm or a withdrawn inference does not move or drop the carried clock; a withdrawn inferred version leaves `fixed_version` only if no package of the life has a fix.
   - **Known limit.** The clock moves only between lives that are open at the same time. A move without overlap (the old source stops before the new one reports the CVE, and the CVE returns under the other source later) restarts the clock. Accepted.
   - **One finding in the SLA count.** When both sources have an open life with a fix for one CVE and package (an inferred fix of the scan next to the NVD finding), only the one that is due first is counted and listed.
   - **`db_closed` still counts the life that a move closes** (decided 2027-01-02). `db_closed` and `removed` count closed lives, not (host, CVE) episodes, and the scanner's data did change. `opened` and `fixed` count episodes, so a move does not show there. The recount of `daily_host_activity` reads the same lives, so the consistency check stays in line.
3. Still present: update only when severity, tier (`tier_at = now`), fix (`fix_at` set once, when `fixed_version` first becomes non-empty) or `installed` changed.
4. Missing key: close. Reason from `pkg_changes` of the host since `closed_after` for that source or its binaries (`fixed` / `removed`, with `pkg_change_id`, `approval_id`, `fixed_to`, and `fixed_count+1` on the change), else `db_change`.
5. **Closes need proof.** No close for an ecosystem the scan did not replace (`replaceLang=false`), and none at all when the scan has a limit (`findings-capped`, `findings-rejected`, `os-eol`, `os-unknown`). `SaveScanFailure` opens a `gap_scan` event; the next good scan closes it. This follows "not covered is not clean" and "prefer false positives".
6. The advisory matcher (`github-repo` findings) calls the same helper for its ecosystem.

Budget: an unchanged rescan writes 0 history rows; `SaveScan` of the biggest host at most +15%; a fleet-wide rescan after a Trivy DB update adds about 1 s in total.

### 2.3 SaveImageScanSource (digest lives)

Diff the incoming findings against the open `image_life` rows of the digest. First successful scan: insert all with `initial=1`. Later scans: open and close (`db_change`) only what differs. When a digest gets its first scan, compute `image_transitions` for each distinct predecessor in `container_deploy.prev_digest_id` (one anti-join over about 1,400 rows per pair). `SaveImageScanFailure` records a scan gap on the digest and closes nothing. `PruneImages` keeps deleting current-state rows; `image_life` stays until retention.

Budget: first scan of a new digest roughly doubles its row inserts (N more rows, two indexes); a rescan with an unchanged result writes 0 rows; biggest image at most +25% on first scan and +10% on rescan. No statement touches `containers`, so cost is independent of how many containers run the image.

### 2.4 Feeds and daily job

`ReplaceKEV` diffs the KEV set and writes `cve_flag_history` (a few rows per day). The daily job runs at start-up and hourly; when the UTC day is past `last_snapshot_day` it writes `daily_counts` and `daily_host_counts` by `INSERT ... SELECT` from the count tables in one small transaction. A missed day stays missing and the chart shows a gap.

### 2.5 Precision and gaps, as shown to the user

- Every time is a window: "fixed between A and B, confirmed by the scan at C".
- A date D inside an open or closed gap of a host marks that host "state unknown on D (no inventory since ...)" in every date-D view; it is never silently counted as clean or as open.
- D before `recording_since` or before the host's `first_seen`: "no history recorded for this date".

## 3. Backfill and migration

| data | on migration |
|---|---|
| `hist_hosts`, `hist_digests` | from `hosts`, `containers`, `image_scans` |
| `finding_life` (open) | from `finding_groups`: `opened_at = MIN(first_seen)`, `present_since = 0`, `fix_at = opened_at` with the approximate flag when a fix exists (the stricter choice; the SLA step decides how to treat the flag) |
| `image_life` (open) | from `image_findings`, `opened_at = migration time`, `initial=1` (there is no first_seen for images) |
| `container_deploy` | current containers, `from_after = 0` |
| `pkg_changes` | empty; one `baseline` event per host |
| rollouts | `host_events` kind `rollout` from `approvals` plus the audit rows `task_*` (exact times) |
| past fixes by PatchSight | step H10: proposals in `verified_fixed` give closed lives (host, CVE, package, installed to fixed version, approval, window = approval to rescan), flagged backfilled |
| assessments | already complete (`assessment_events`) |
| daily tables | one snapshot at migration; trends start there |

### 3.1 Repair of container deployments (migration 0100)

Every container name of a live host with an image digest must have one open `container_deploy` row of one of its digests. Two write paths broke this:

- A host listed one container name twice with two digests. The `containers` table has no key, so both rows were stored. One open deployment can match only one of them. Both rows stay in `containers`, because they feed the image scan and the coverage: a dropped digest could hide a vulnerable image. The check now accepts an open deployment of any digest of the name. The sync and the heal open the smallest digest, whatever the list order, and keep an open deployment of any digest of the name. So the choice does not flap between scans.
- A deployment of another digest stayed open when the container hash did not change. The old heal looked at container names only. It now compares the digest too.

Migration 0100 repairs existing databases. The daily history job runs the same text before the consistency check (`Store.HistoryHealDeploys`). The repair follows migration 0072 and adds no history that is not known:

- It never changes `containers`.
- It closes an open deployment whose digest is not among the digests of the container now, or whose container is missing from a known docker list. The closed row gets `to_at` = now and `to_after` = `from_at`. This is the only bound that is certain.
- It opens a baseline row (`from_after = 0`, no previous digest) for each container without an open deployment.
- It writes no event, no transition and no activity count. Rows that match are not touched. A second run writes nothing.

Optional and worth an Infra question: Zabbix keeps the text history of the dpkg item for its history period. A one-shot tool could replay `history.get` per host through the same diff and backfill real `pkg_changes` for those weeks. Not on the critical path.

The migration backfill inserts about 1.2M rows; run it as resumable batches at start-up behind `history_state` marks (pattern of `ensureVulnSummary`), not inside the migration transaction.

## 4. UI

All routes tenant-scoped through `hist_hosts`. Every header sorts server-side; paged tables have the items-per-page selector.

| page | content | source and index | est. p95 |
|---|---|---|---|
| Host, tab "History" (`/hosts/{name}/history?from=&to=`) | three tables: package changes (with "fixed N CVEs" and the run link), findings opened/closed, containers and events | `pkg_changes_host`, `fl_host_opened`, `fl_host_closed`, `cd_host`, `host_events_host` | under 50 ms |
| CVE timeline (tab "Timeline" of the CVE page, `/cves/{id}/timeline`; the old `/history/cve?id=` redirects there) | sentence "first seen, N hosts at peak, last host fixed at T (or still open on N)"; step chart of affected hosts over time; table of lives per host and container | `fl_vuln`, `il_vuln` then `cd_digest` | under 60 ms |
| Open on date D (same tab, `?date=D&mode=known|exposed`) | hosts and containers with the CVE on D, plus the "unknown on D" hosts | same indexes with the interval predicate | under 60 ms |
| Open on date D without a CVE (`/history/day?date=`) | per-host counts on D by tier and severity; no row list of millions | `daily_host_counts` (day prefix) | under 30 ms |
| Weekly changes (`/history/changes?week=`) | per host: packages changed, CVEs fixed, opened, runs, gaps; second table: packages changed on most hosts | `daily_host_activity` (7 x 500 rows); `pkg_changes_time` | under 40 ms; package table under 120 ms |
| Trends (`/history/trends?range=`) | one small line chart per tier, opened vs fixed per week (two lines), hosts with act-now findings (numbers instead of charts below 4 data points); opened and fixed count one per (host, CVE) | `daily_counts`, `daily_host_activity` | under 30 ms |
| Host x CVE answer | on the host's CVE detail: "fixed between A and B by libssl3 3.0.11 to 3.0.13, run #123" or "changed outside PatchSight" | `fl_host_*` plus `pkg_changes` by id | under 10 ms |

Sorting rule: time sorts are index-ordered with `LIMIT/OFFSET`. Other columns sort a bounded set in SQL: one host within a date range, or one CVE (at most a few thousand lives), or at most 500 grouped host rows. The bench proves the bound on the biggest host over the full retention.

Query sketches:

```sql
-- host findings closed in a range, default sort
SELECT l.*, c.name, c.old_version, c.new_version, c.window_from, c.window_to, c.approval_id
FROM finding_life l LEFT JOIN pkg_changes c ON c.id = l.pkg_change_id
WHERE l.host_id = ?1 AND l.closed_at >= ?2 AND l.closed_at < ?3
ORDER BY l.closed_at DESC LIMIT ?4 OFFSET ?5;

-- fleet: hosts with CVE X known open on D (host side)
SELECT h.name, l.gs, l.installed, l.opened_at, l.closed_at, l.reason
FROM finding_life l JOIN hist_hosts h ON h.id = l.host_id
WHERE l.vuln_id = ?1 AND l.opened_at <= ?2 AND (l.closed_at IS NULL OR l.closed_at > ?2)
  AND (h.gone_at IS NULL OR h.gone_at > ?2) AND h.tenant_id IN (...scope...);
-- exposed mode: l.present_since <= ?2 AND COALESCE(l.fixed_to, l.closed_at, 9e18) > ?2

-- container side: digests that had X on D, then who ran them on D
SELECT h.name, d.container, g.repo
FROM image_life i JOIN container_deploy d ON d.digest_id = i.digest_id
  JOIN hist_hosts h ON h.id = d.host_id JOIN hist_digests g ON g.id = i.digest_id
WHERE i.vuln_id = ?1 AND (i.initial = 1 OR i.opened_at <= ?2) AND (i.closed_at IS NULL OR i.closed_at > ?2)
  AND d.from_at <= ?2 AND (d.to_at IS NULL OR d.to_at > ?2) AND h.tenant_id IN (...scope...);

-- "when was X fixed in container C on host Y": walk the deployments of (Y, C) in order;
-- the fix is the first deployment whose digest has no life of X after one that had it.
SELECT d.from_after, d.from_at, d.digest_id, d.prev_digest_id,
  EXISTS(SELECT 1 FROM image_life i WHERE i.digest_id = d.digest_id AND i.vuln_id = ?3) AS has_x
FROM container_deploy d WHERE d.host_id = ?1 AND d.container = ?2 ORDER BY d.from_at;
```

Charts: server-rendered inline SVG like `internal/web/charts.go` (strict CSP, no script), lightness ramp plus the pattern defs already in `layout.html`, CVD-checked; every chart has a sortable data table below it.

## 5. Build plan

Each step is one Sonnet worker and one mergeable branch. Every step ends with `make check` green.

| # | step | files | acceptance |
|---|---|---|---|
| H1 | Schema, dimensions, hook points. The whole migration; `history.go` with `hist_hosts`/`hist_digests` upkeep, time helpers, `bumpActivity`, `[history]` config, and three no-op hooks called from `ReplaceSnapshot`, `saveScan`, `SaveImageScanSource` (plus failure paths), each hook living in its own stub file. | migration, `history.go`, `history_pkg.go`, `history_life.go`, `history_image.go` (stubs), one call each in `store.go`, `findings.go`, `images.go`, `internal/config` | migrate tests green; dimension rows equal hosts and digests after every write path; tenant copy test in `leak_test.go`; scalebench write paths within 3% of before |
| H2 | Package capture (2.1 items 1-5, 7, 8), gap handling, run link | `history_pkg.go` + test | replay oracle: baseline plus `pkg_changes` in order equals `packages` for every host after 200 random snapshot steps; truncated item writes one gap and 0 changes, recovery diff is exact; unchanged snapshot writes 0 rows; bench: ReplaceSnapshot unchanged +150 ms or less |
| H3 | Host finding lives (2.2), open-life backfill, gone sweeper, advisory hook | `history_life.go` + test, one call in `advisories.go` | open lives equal `finding_groups` keys after every write; upgrade closes with `fixed` and the right `pkg_change_id`; capped scan closes nothing; unchanged rescan writes 0 rows; bench: SaveScan biggest host +15% or less |
| H4 | Image lives, deployments, transitions (2.1 item 6, 2.3), backfill | `history_image.go` + test | open lives equal `image_findings` keys; an image on 200 containers writes the same number of history rows as on 1; bench: SaveImageScan biggest image +25% first scan, +10% rescan, 0 rows unchanged |
| H5 | Daily job, retention prune, KEV flag history, `VerifyHistory` (all invariants above plus activity recount), wired into the nightly verify | `history_daily.go`, `exploit.go`, scheduler in `cmd` | fake-clock test: one snapshot per day, none duplicated, missed day stays empty; prune keeps open rows; `VerifyHistory` empty after every write-path test |
| H6 | Time-travel oracle and bench. A test drives 300 random import steps with a fake clock and keeps the true state per step, then compares date-D answers for random (D, CVE, host). `scalegen -history 24mo` seeds history directly; scalebench gains the history pages and DB size per table | `history_oracle_test.go`, `internal/scalegen`, scalebench test, `docs/SCALE.md` | oracle equal on host and container side, known and exposed mode; seeded 1.5M + 24 months builds; size per table reported against section 1 |
| H7 | Store reads and host History tab, Host x CVE answer | `history_read_host.go`, `web/history_host.go`, template | handler tests for sort on every header and `per=`; leak tests; bench p95 under 200 ms on the biggest host, full range |
| H8 | CVE timeline and open-on-date-D pages | `history_read_cve.go`, `web/history_cve.go`, templates | answers equal the H6 oracle; unknown-on-D hosts listed; bench p95 under 200 ms for the most widespread CVE |
| H9 | Weekly changes and trends | `history_read_fleet.go`, `web/history_fleet.go`, `charts.go`, templates | chart palette test (existing CVD check); bench p95 under 200 ms; data table under each chart |
| H10 (done) | Backfill from `verified_fixed` proposals and approvals/audit; optional Zabbix history replay tool after the Infra answer | `history_backfill.go`, `cmd` | idempotent (second run writes 0 rows); backfilled rows flagged and labelled in the UI |

### H10 as built: backfill of past fixes

`history_backfill.go`, migration `0058` (`pkg_changes.backfilled`), started from `cmd/patchsight/history.go` after the open-life and image backfills. Nothing to run by hand: with `[history] enabled = true` it runs at start-up in the history job goroutine.

- **Fixes.** Every `proposals` row in state `verified_fixed` gives, per target (CVE, package), one closed `finding_life` (`flags` bit 1 backfilled, reason `fixed`, `approval_id`) and one `pkg_changes` row (`backfilled = 1`, installed to fixed version, `link = 2` with an approval, 0 without). Window: approval time (proposal creation when there is no approval) to the `verified_fixed` event of the proposal (`proposal_events`). `opened_at` is the proposal creation, the real exposure began earlier (`present_since = 0`). Everything is approximate and shown as such: the host History tab, the CVE timeline and the date-D list tag these rows "(backfilled)" with a tooltip, and the day view says how many of that day's fixes are backfilled (the per-day counts come from snapshots and never include them). A proposal without an approval is a fix outside PatchSight that the scan confirmed: it is backfilled with no run link.
- **Rollouts.** The migration did not write them, so this step does: one `host_events` row of kind `rollout` per approval (`at` = approval time, `until_at` = last `task_*` audit row of it, exact times, so no flag). This part also runs on every later start for approvals above `history_state` `rollouts_backfill_pos`.
- **Safety.** Idempotent: a target is skipped when a backfilled life with the same key and close exists; a second run writes 0 rows (tested). Real data wins: a target is skipped when any life of the key (host, ecosystem, CVE, source package) is open, when a real (not backfilled) life overlaps its window, or when the finding is still in `finding_groups`; a real `pkg_changes` row of the same package and fixed version inside the window is linked instead of adding a backfilled one (only its `fixed_count` is raised). Nothing is ever closed that real data shows open; skipping is the safe direction, so a CVE that was fixed and came back stays out of the backfill.
- **Gating.** Waits for `lives_backfill = done` (retried on the next start), then runs the fix part once behind the mark `past_fixes_backfill`. `HistoryBackfillPast` runs both parts without the marks (tests, one-off use).
- **Open.** The optional Zabbix `history.get` replay for real `pkg_changes` of earlier weeks is not built (waits for the Infra answer).

Parallel: H2, H3, H4, H5 after H1 (disjoint files; H5 is the only one touching `exploit.go` and `cmd`). H7, H8, H9 after H6, in parallel; the only shared edits are one line each in `routes.go` and the nav in `layout.html`, merged in order. H10 any time after H3. H3 needs H2 merged for the `fixed` reason test only; it can develop against a hand-inserted `pkg_changes` row.

Relation to the diff import (SCALE-DESIGN steps 3-4): it replaces the "read old rows, diff in Go" part of each hook with the delta it already computed; the hook signature takes (old, new) from H1 on, so that is a call-site change.

## 6. Risks and rejected alternatives

Risks:

- **`image_life` volume** depends on the real rebuild rate, which I assumed. Measure per-table size in /diag from day one. If it runs hot: shorten retention for retired digests first, then store a new digest as a delta against its predecessor.
- **`fixed` vs `db_change` misattribution** when a package change and an advisory change fall in the same scan window. The package change wins. Accepted: the row still shows the exact versions.
- **Window width** equals the Zabbix item interval. Exact times need the dpkg.log item (open owner decision 1 of SCALE-DESIGN); the `exact_at` column is ready.
- **Backfilled `fix_at`** is approximate and stricter than reality; the SLA step must decide whether flagged rows count.
- **Writer contention**: H2 adds work to the fleet-wide snapshot transaction (W1). It is bounded by changed hosts, but the real cure is still the diff import.
- **Tenant move** carries the full history to the new tenant. If the owner wants history to stay with the old tenant, `tenant_id` must be stamped per row instead (larger rows, harder scoping).
- **Migration number collision** with the parallel container redesign; assign at merge.

Rejected:

- **Full event log plus replay** (event sourcing): date-D questions become scans over all events; needs snapshots anyway.
- **Periodic full snapshots of findings**: 1.5M rows per day, and no link to the cause of a change.
- **Soft-delete on `findings` (`fixed_at` column)**: bloats every hot index of the current-state tables the last four migrations made fast.
- **Per-container history rows** (`container_findings` over time): the 24 s to 48 min mistake again, permanently.
- **Lives per (host, repo, CVE) for containers** (SCALE-DESIGN 2b): fans out per host and loses which container ran which digest.
- **Triggers for capture**: cannot know scan coverage, limits or windows, and fire on today's delete-and-reinsert.
- **Separate history database file**: no atomic commit with the main file in WAL mode.
- **Reopening a closed life in place**: rewrites history.
