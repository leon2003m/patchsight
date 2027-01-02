# PatchSight scale design: 500 hosts, 1.5M findings, pages under 200 ms

**Summary.**
- Decided (2026-11-19): make PatchSight fast at 500 hosts and 1.5 million findings, with every page under 200 ms. Keep SQLite. Write the totals once, when the data changes, and read them on each page. Do not recompute them for each page view.
- Built: partly. The plan was written first. The real work then followed in [SCALE.md](SCALE.md) and [HISTORY-DESIGN.md](HISTORY-DESIGN.md). The plan changed on the way. The "Status of this plan" table shows which parts exist.
- This page is a design record. It keeps the original reasoning. Where it differs from SCALE.md or the code, SCALE.md and the code are right.

## Why this page exists

This page explains why the pages were slow at large size and what design fixes that. A developer who changes the database, the import or the list pages needs it. The plan comes from reading the code on the `main` branch (the main line of development in git). It was written before any measurement. The measurements are in [SCALE.md](SCALE.md).

Words used on this page:
- **Host**: one computer that PatchSight watches.
- **Finding**: one security problem on one host. For example, one flawed package on one host. [Glossary](GLOSSARY.md#finding).
- **Container and image**: a container is an isolated program box. An image is the package it starts from. A **digest** is the unique fingerprint of one image version. [Glossary](GLOSSARY.md#digest).
- **CVE**: the public ID of one known security flaw. [Glossary](GLOSSARY.md#cve).
- **KEV and EPSS**: KEV is a list of flaws that attackers use now. EPSS is a score for how likely an attack is. [Glossary](GLOSSARY.md#kev).
- **Tenant**: one customer or group whose data is kept apart from the others. [Glossary](GLOSSARY.md#tenant).
- **Scope**: the set of data that the current user may see. `Scope.All` means everything. The zero `Scope` matches nothing.
- **p95**: the time that 95 out of 100 requests beat. [Glossary](GLOSSARY.md#p95).
- **Aggregate or derived table**: a small table of totals that the program computes from the big tables.
- **WAL**: the write-ahead log of SQLite. SQLite writes changes there first.
- **Migration**: a numbered SQL file that changes the database layout. `0050` means migration number 50.
- **Zabbix**: our monitoring system. [Glossary](GLOSSARY.md#zabbix).
- **Trivy**: the vulnerability scanner that PatchSight uses.
- **Assessment**: a note from a user about one finding (for example "not affected").
- Other terms: see [the glossary](GLOSSARY.md).

## Assumed size at the target

- About 750k `findings` rows. They give about 400k `finding_groups` rows.
- About 1M `packages` rows (100k distinct names).
- About 2,500 containers on about 600 digests, with about 240k `image_findings` rows.
- The `image_findings` rows expand to about 1M (container, finding) rows on the `/vulns` page.

The three table names `findings`, `finding_groups` and `image_findings` relate like this. `findings` holds the rows for hosts. `finding_groups` holds the same findings grouped for display. `image_findings` holds the findings of container images.

## Status of this plan (checked against the code, 2026-11-22)

| Plan item | Status |
|---|---|
| Phase 1 to 4: SQLite settings, a slimmer /vulns, diff-based import | Partly built. SCALE.md reports sized caches, the checkpoint after cycles, and a diff-based `SaveScan` and `SaveImageScan` (an unchanged rescan writes no finding rows). Whether `ReplaceSnapshot` is diff-based was not verified. |
| Phase 5 and 12: `pkg_changes`, `finding_life`, daily snapshots | Built, as migration `0048_history.sql` and later. The names and rules changed. See [HISTORY-DESIGN.md](HISTORY-DESIGN.md). |
| `container_findings`, `container_finding_counts` | Superseded. Built as migration `0044`, replaced by the image facts of `0049`, and dropped by migration `0050`. |
| `cve_summary` | Superseded. Built as `0044`, replaced by `cve_agg` (`0049`), and dropped by `0050`. |
| `host_rollup` | Built (migration `0045`). |
| `package_names` | Superseded by `package_stats` (migration `0046`). See the last sections of this page. |
| Rank keys on the proposal row | Built (migration `0047_proposal_rank.sql`). |
| `tenant_counts`, `daily_tenant_counts`, `mttr_monthly` | Not found as tables in the migrations. The history work uses other names (`count_rollup`, `daily_counts`). |
| `maxGroupScan` and `Partial` removed | `maxGroupScan` is gone from the code. `compactCap` and `containerRowCap` still exist. |
| Choice: stay on SQLite | Still true. |

Two rules changed after this plan. HISTORY-DESIGN.md has the new rules.
- This page says: a finding that returns within 7 days reopens the same row. HISTORY-DESIGN.md says: a returning finding opens a new row. The 7-day idea is dropped.
- This page says: closed rows older than 24 months fold into a monthly table. HISTORY-DESIGN.md says: the system prunes them after 24 months (no monthly table).
- The daily count table is called `daily_tenant_counts` here and `daily_counts` in HISTORY-DESIGN.md and SCALE.md.
- The "run window" of a roll-out differs too. This page says: from the approval `started` time to `task_finished_at`. HISTORY-DESIGN.md says: from the approval creation to `task_finished_at` plus one poll interval.

In the phase table below, "step 3" means "diff-based import". In SCALE.md, "step 3" means "the pair tables are gone". The two uses are different.

## 1. Where the current design breaks

Why: to fix the speed, we first need to know which code is slow and why.

The host side is already in good shape. `finding_groups`, `finding_group_counts` and the ordered index (migration 0033) scale. The slow parts are the container side, the CVE view, the package view and the import.

**Reads** (what happens at 1.5M findings)

| # | Where | What happens |
|---|---|---|
| R1 | `internal/web/handlers.go:549` | Every `/vulns` request calls `ListCVEGroupsScoped`, even in the findings view. That calls `ListCombinedScoped(…, maxGroupScan=200000)` (`vulngroups.go:102`). It calls it a second time when a priority filter is set (`:113`). The findings view then lists again (`handlers.go:555`). A vector filter adds a fourth pass (`:568`). So one page can need up to four full passes. |
| R2 | `vulngroups.go:12` `maxGroupScan` | Each pass loads up to 200k full `ListedFinding` rows into memory (title, URL, binaries). That is 100 MB or more per request, times 8 reader connections. Above 200k, the list is cut in urgency order. Then `Partial` is set. CVE counts, hosts per CVE and the KEV/EPSS part of act-now count too low. At 1.5M this is the permanent state. |
| R3 | `combined_fast.go` `containerSide` | For each request: it reads all containers in scope, then every `image_findings` row of their digests (about 240k). It computes the tier in Go, sorts, builds a heap per tie class, and loops over assessments times containers. The cost grows with all image findings, for each page view. |
| R4 | `combined_fast.go` `hostSide` | For each request, it builds these sets: `kernelSets` (all hosts and kernel packages), `orphanSets`, `thirdSets` and `currentAssessments`. Then it binds thousands of keys as JSON and matches them by `g.host\|\|char(31)\|\|g.gs…`. No index can serve this match. A free-text search (`LIKE '%x%'` on four columns) makes up to three full passes over `finding_groups`. `compactCap=20000` only chooses which pass. |
| R5 | `packages.go:186` `PackageInventoryScoped` | It runs `GROUP BY kind,name` with two `COUNT(DISTINCT)` over the 1M-row union and `instr(lower())`. It loads all of the about 100k groups into Go, then slices them. Each request needs a full scan and a temporary B-tree (a sorted work table). This takes seconds. |
| R6 | `status.go` `hostStatus`, `store.go:548` `listHosts` | `imageSevCounts` groups all of `image_findings` on every `/hosts` request and every Zabbix status poll. `listHosts` runs eight correlated `COUNT(*)` for each host. The `packages` count alone walks about 1M index entries. `overview.go:218` adds a correlated `EXISTS` over `findings`. |
| R7 | `proprank.Page`, `ListOpenProposalsScoped(MaxOpen=2000)` | The `/proposals` page loads and JSON-decodes the `targets` of every open proposal (500 hosts times hundreds of targets) on each request, to rank them. |
| R8 | `containers_inv.go:20` `containerRowCap` | It groups by repository in Go. This is fine at 2,500 containers. But the cap cuts the list, and the total then describes only the cut list. |

**Writes**

| # | Where | What happens |
|---|---|---|
| W1 | `store.go:224` `ReplaceSnapshot` | Every 5 minutes it runs `DELETE FROM hosts` (with cascade delete). Then it re-inserts about 1M package rows (three indexes), containers, language packages and more. It runs one unprepared `ExecContext` per row, in one transaction. Then `refreshHostPkgStats("")` joins all packages with all findings. This holds the write lock for tens of seconds and writes hundreds of MB of WAL per cycle. More than 99% of the data did not change. |
| W2 | `findings.go:159` `saveScan`, `images.go:167` | It deletes and re-inserts all findings of a host or digest. Each row touches six B-trees (index trees) and one description upsert. A Trivy database update rewrites all 750k + 240k rows. |
| W3 | `store.go:72` | The program has one writer connection. A user's assessment POST waits behind W1 and W2 for their full time. |
| W4 | `findings.go:244` `PruneScans` | Two `NOT IN (SELECT vuln_id FROM findings)` queries per scan cycle. No index starts with `vuln_id`. |
| W5 | `store.go:64`, `readonly.go:59` | The default page cache is 2 MB per connection. There is no memory map (mmap), and no `ANALYZE` or `PRAGMA optimize` anywhere. There is no explicit checkpoint. A slow reader (R2) pins the WAL while W1 makes it grow. |

## 2. Target data architecture

Why: the goal is that every page does cheap work. Then the page time does not grow with the fleet size.

**Principle.** Every page is one index-ordered range read plus a few reads of small aggregate tables. The program writes everything derived in the same transaction as the rows it derives from. It uses the existing "rebuild the slice" pattern of `refreshFindingGroups`. So aggregates are never stale relative to the rows.

**Prerequisite: diff-based import.** The functions `ReplaceSnapshot`, `saveScan` and `SaveImageScanSource` compute the difference against the stored state in Go. (`saveScan` already loads the old keys for `first_seen`.) They apply only inserts, updates and deletes. They use prepared statements and one transaction per host or digest. A fleet-wide transaction no longer exists. Hosts that Zabbix no longer lists are removed in one final small transaction. This removes W1 to W3. It makes every aggregate cheap to keep current. It also produces the events that section 2b needs.

**Row level (stays):** `findings`, `image_findings`, `packages`, `containers`, `finding_groups`.

**New or extended derived tables** (planned names; see the status table above for what exists)

| Table | Grain (what one row stands for) | Rows | Updated when |
|---|---|---|---|
| `finding_groups` + new columns | As today, plus `tenant_id`, `tier_eff`, `kernel_inactive`, `reboot_pending`, `orphaned`, `third_party`, `third_lowered`, `assessed_until` | 400k | Host scan; host snapshot delta (kernel, reboot and origin inputs); assessment write; KEV/EPSS refresh (third-party lowering) |
| `container_findings` | (host, container, vuln_id, pkg, installed), with `tenant_id`, `digest`, `image_repo`, the sort ranks, filter columns, `vex_lowered`, `tier_eff`, `assessed_until` | 1M | Image scan of the digest; container delta of the host; assessment; feed refresh |
| `container_finding_counts` | Twin of `finding_group_counts`, per host | about 100k | Same transaction |
| `tenant_counts` | (tenant_id, location, tier_eff, sevrank, hasfix, maxfix, vector, impact, remote_unauth) to n | a few thousand | Same transaction. A `'*'` rollup row set serves the All scope. |
| `cve_summary` | (tenant_id, vuln_id): findings, hosts, with and without fix, worst tier, worst severity, remote, KEV, EPSS, `act_now`, title, URL, each split by location; `'*'` rollup | about 60k per tenant set | Recomputed for the CVE ids that a delta touched; KEV/EPSS columns in the feed transaction |
| `host_rollup` | Per host: every count that `/hosts` and the status API show (packages, upgradable, containers, image severities, critical split, act-now CVEs) | 500 | Same transaction |
| `package_names` | (tenant_id, kind, name): hosts, versions; `'*'` rollup | about 100k per tenant set | Snapshot delta |

Grain means what one row stands for. Titles, URLs and VEX text stay in the base tables. VEX is a vendor statement about whether a product is affected. The program fetches them by primary key, only for the rows of the page.

Kernel, orphan and third-party state is now computed for each request. The reason: it "changes without the findings changing" (`critical.go`). It changes only through the snapshot of the host itself. That is a write that we control. So the snapshot delta recomputes the flags for that host. The function `listCombinedSlow` stays as the test oracle (the slow, simple version that tests compare against). Time-dependent state (assessment expiry, parking cutoff) is stored as a timestamp. It is applied as a residual filter at read time. It is never baked into a flag. Parked counts keep today's partial-index query. (Parking means a finding that a user set aside for a time.)

**Per view**

| View | Source | Pagination |
|---|---|---|
| `/vulns` findings | Two keyset streams (`finding_groups`, `container_findings`) with the same order key, merged in Go. Totals come from the count tables. | Keyset (`after=` cursor) |
| `/vulns` per CVE, no filter, or location and priority only | `cve_summary`. The hero counts (the big numbers at the top) come from `tenant_counts` and `host_rollup`. | Offset (at most 60k rows, index order) |
| `/vulns` per CVE, other filters | Live `GROUP BY vuln_id` over the two row tables through `(vuln_id, tenant_id, host)`. It is exact and has no cap. | Offset over the grouped result |
| Free-text search | First resolved against `cve_summary` (id, title) and `package_names` (100k-row scans, about 20 ms). Then driven by index. | As above |
| `/hosts`, status API | `host_rollup` | None (500 rows) |
| `/packages` | `package_names` | Offset |
| `/containers` | SQL `GROUP BY` repository over `containers` (2,500 rows) | Offset. Remove `containerRowCap`. |
| `/proposals` | Rank keys stored on the proposal row by `SyncProposals` and the feed refresh. The `targets` JSON is read only on the detail page. | Keyset by (rank bucket, id) |

Keyset pagination means "give the rows after this key". Offset pagination means "skip N rows".

Broad attribute filters on the CVE view in the All scope are the one case that may miss 200 ms. An example is severity=MEDIUM, about 600k rows. Do not build for it in advance. Let the benchmark decide. If it misses, add a second summary at the grain (tenant, vuln_id, location, tier, severity, hasfix).

**Indexes**

- Both row tables: the default order, once without prefix (All scope) and once with the prefix `tenant_id`. Also `(vuln_id, tenant_id, host)` and `(host, …)` as today. `container_findings` also gets `(digest)`.
- Other whitelisted sorts get only the unprefixed index.
- A scope with fewer than about 50k rows (known from `tenant_counts`) is fetched through `(tenant_id, host)` and sorted in memory. Larger scopes use the ordered index, with the tenant as a residual filter. For several tenants, the program merges the sorted streams in Go (a k-way merge).
- `cve_summary(tenant_id, act_now DESC, kev DESC, worst_tier, epss2 DESC, worst_sev, hosts DESC, vuln_id)`. `package_names(tenant_id, hosts DESC, name)` and `(tenant_id, name)`.
- `findings(vuln_id)` for W4. Drop `findings_severity` if `EXPLAIN` in the benchmark shows that nothing uses it.

**Tenant scoping with pre-aggregates.**
- `hosts.tenant_id` stays the single source of truth.
- Derived rows carry a copy. A tenant change of a host is a host delta. It rebuilds all its derived rows in the same transaction.
- Hosts without a tenant are stored as `''`. Only the All scope reads them.
- `'*'` rows are readable only when `Scope.All`. The zero `Scope` still matches nothing.
- `leak_test.go` gets one generic check for each derived table. "Leak" here means data that crosses from one tenant to another. The check says: the copy equals `hosts.tenant_id`, and a tenant scope never reads `'*'` or `''`.
- `VerifyAggregates` (section 3) checks the same in production.

**SQLite settings**

- Writer: WAL, `synchronous=FULL`, `cache_size=-131072`, `busy_timeout=5000`, `foreign_keys=1`. Keep `synchronous=FULL`. The audit chain and the approvals must survive a power loss. After the diff import, the commits are small.
- Read pool: connections = min(2 x cores, 16). Each has `cache_size=-32768`, `mmap_size` 8 GB, `temp_store=2`, `query_only=1`. Each page has a 10 s context deadline so that no reader pins the WAL. Check that the driver `modernc` honors `mmap_size`. The benchmark decides.
- Checkpointing: `wal_autocheckpoint=4000`, `journal_size_limit` 256 MB. Run `wal_checkpoint(PASSIVE)` after each collector cycle and scanner cycle. TRUNCATE would wait for readers while it holds the writer lock. This is implemented (see SCALE.md). Show the WAL size in the health endpoint.
- Planner: run `ANALYZE` once after the migration. Run `PRAGMA optimize` after each cycle.
- No write transaction above about 2 s or 50k rows.

**SQLite or Postgres: stay on SQLite.** Every break in section 1 is a problem of method: the program aggregates per request, and the import rewrites everything. Postgres fixes none of them. It also costs:
- a port of about 40 store files of SQLite-specific SQL;
- a second service for the infra team;
- the read-only-process model of the chat bot.

One node, one writer process and a 4 to 8 GB file that fits the page cache is where SQLite works best. Switch when any one of these is true after the phases below:

1. A second writing process or high availability (HA, a spare system that takes over) is required.
2. The writer is busy more than 30% of wall time, or an import cycle cannot finish within one poll interval.
3. More than about 5M listed findings, or a file above 20 GB.
4. The p95 wait of a UI write is above 1 s.
5. Ad-hoc analysis over the history becomes a product feature.

A cheaper step before that is the driver. A SQLite built with CGo or WASM is typically 1.5 to 3 times faster than `modernc`.

## 2b. History (required: forensics and audit)

Why: today PatchSight forgets. The answer to "when did this get fixed, and by which update?" must exist for investigations and audits. Forensics means finding out what happened after an incident. An audit means a check by an outside person.

Status: built, with changed names and rules. The final design is in [HISTORY-DESIGN.md](HISTORY-DESIGN.md). This section keeps the first plan.

Today a fixed finding is deleted (`findings.go:186`) and the package list is overwritten. The plan adds three tables. The program writes all of them from the import deltas in the same transaction.

**`pkg_changes`, the package change log.** One row for each change that PatchSight saw. The columns are:
- host, `tenant_id`, name, arch (the CPU type of the package);
- `old_version` and `new_version` (`''` means installed or removed);
- `observed_at` (the refresh that saw the change);
- `window_from` and `window_to` (the Zabbix clock of the previous and the current dpkg item value; PatchSight already stores it as `packages_at`);
- `exact_at` (NULL unless a better source exists);
- `source` and `approval_id`.

- Precision: the UI says "between `window_from` and `window_to`". It never shows a point in time, unless `exact_at` is set. `exact_at` needs the agent to send `/var/log/dpkg.log` or the apt history (see open decision 1 in section 5).
- Roll-out link: a change gets an `approval_id` when its window overlaps a Semaphore run that PatchSight started on that host (approvals `started` to `task_finished_at`). Semaphore is the tool that runs the playbooks. A change without a run reads "changed outside PatchSight".
- Guards:
  - The first inventory of a host is a baseline. It is not 2,000 "installs".
  - A truncated or stale package item writes one row "inventory gap from A to B" and no diff. So a broken item never logs mass removals.
- Size: 500 hosts times about 40 changes per week is about 1M rows per year. That is about 200 MB with the indexes on `(host, observed_at)` and `(name, observed_at)`. Keep the rows without a time limit.

**`finding_life`, the finding lifecycle.** A "life" is the time from the first sighting of a finding until it is resolved. One row for each (host, ecosystem, vuln_id, source package) for hosts. One row for each (host, image repository, vuln_id, pkg) for containers. A source package is the package that the binary packages come from. The key has no version and no digest on purpose. So an upgrade to a version that is still vulnerable continues the same life.

- Columns: `opened_at`, tier and severity at open and now, `resolved_at`, `reason`, `fixed_by_change` (the `pkg_changes` id), `approval_id`.
- Reasons:
  - `fixed`: the package version changed.
  - `removed`: the package or container is gone.
  - `host_gone`: the host is gone.
  - `db_change`: the installed version is the same, but the advisory changed. This is not a fix, and MTTR excludes it. MTTR is the mean time to remediate (to fix).
  - An assessment is not a resolution.
- Only a successful scan that covered the ecosystem closes a life.
- Original plan, now dropped: a finding that returns within 7 days reopens the same row. See HISTORY-DESIGN.md for the final rule.
- Size: about 1M open rows. An estimated 2 to 3M closed rows per year (image rebuilds make most of them). That is 1.5 to 2 GB after two years.
- Original plan, now changed: closed rows older than 24 months fold into a monthly table. The final rule in HISTORY-DESIGN.md is to prune them.
- The size estimates are assumptions. Check them against the first months of real data.

**Daily snapshots.** The program writes them once per UTC day with `INSERT … SELECT` from the count tables:

- `daily_host_counts(host, day, location, tier, sevrank, hasfix, n)`: about 10k rows per day, about 200 MB per year. After 13 months the program thins them to one per week.
- `daily_tenant_counts(day, tenant_id, location, tier, sevrank, hasfix, n_open, opened, resolved, sla_breached, act_now_cves)`: tiny. Keep it forever. The trend charts read only this table. The charts use a colour-blind-safe colour ramp, as the owner's standing rule demands. SLA is the service level agreement, here the time limit to fix a finding.
- `mttr_monthly(month, tenant_id, tier, sevrank, n, median_days, p90_days)`, built from `finding_life` with reason `fixed`. SLA breaches are open lives that are older than the limit of their tier. A partial index serves them: `(tenant_id, tier, opened_at) WHERE resolved_at IS NULL`.

Everything lives in the same database file. In WAL mode, a transaction across attached files is not atomic.

**How the UI answers the two questions**

- "When was CVE X fixed on host Y, and by which update?" The CVE detail of the host shows the `finding_life` rows. Each row shows these items: open since, resolved in the window A to B, the reason, and the package change (for example "libssl3 3.0.11 to 3.0.13"). It also shows the roll-out run with its link, or "outside PatchSight".
- "What changed on host Y in the week of the incident?" A "Changes" tab on the host takes a date range. It shows one timeline. The timeline merges `pkg_changes`, `finding_life` (opened and resolved), approvals, assessment events and reboot-flag changes. Each is read through a `(host, time)` index. The list is keyset-paged and has a CSV export.

## 3. Correctness rules at scale

Why: a fast page that shows a wrong number is worse than a slow page. These rules keep the numbers true.

1. **No silent truncation.** Remove `maxGroupScan` and `Partial`. Remove `containerRowCap`. Do not use `compactCap` as a change of meaning. Remove `MaxOpen` as a ranking cut. A list is paginated in full, or the page states exactly what it leaves out.
2. **A number is exact, or it shows "N+" or "at least N".** "At least" is allowed only for the result count of a free-text search. That count stops at 10,001. Hero counts, tier counts, per-host counts and status API values are always exact.
3. **Aggregates equal the rows by construction** (same transaction). `VerifyAggregates` recomputes every derived table from the rows and compares. It runs in tests after every write path. In production it runs nightly and after migrations. A mismatch triggers four things: a rebuild, an error log, a health flag on the status API, and a UI banner "counts are being recomputed".
4. **The UI shows the age of the data, not the age of the aggregate.** The existing scan and refresh banners show it. History pages state "as of <day>" and use the time-window wording of section 2b.
5. **"Not covered is not clean" survives pre-aggregation.** This means: a host that was not scanned is not a safe host. `host_rollup` stores the coverage state next to the counts. A host without a successful scan has NULL counts, not zeros.
6. **Changes caused by time are residual filters.** Examples are expiry, parking and staleness by age. They are residual filters on stored timestamps, or explicit sweeper writes such as `SweepAssessments`.

## 4. Phased plan

Why: each step is small and can merge alone. The order puts the cheapest and most useful steps first.

Each step is one mergeable branch. "Bench" is the scale benchmark at 1.5M findings (see [SCALE.md](SCALE.md)). Until it existed, the Default fleet of `internal/testsupport/perffix` scaled to 500 hosts was the stand-in. "Step 3" on this page means diff-based import.

| # | Goal | Files | Acceptance |
|---|---|---|---|
| 1 | SQLite settings, checkpoint after cycles, `ANALYZE` and `optimize`, page deadline | `store.go`, `readonly.go`, `collector.go`, `vuln/scanner.go` | Bench shows no regression. WAL stays under 300 MB during import. `readpool_test` is green. |
| 2 | `/vulns` builds only what the view shows. Act-now comes from an aggregate query, not from loading all rows. | `handlers.go:540-580`, `vulngroups.go` | The findings view makes one `ListCombinedScoped` call. `vulnsview_test` is green. |
| 3 | Diff-based `saveScan` and `SaveImageScanSource`, with prepared statements | `findings.go`, `images.go`, `finding_groups.go` | An unchanged rescan writes 0 finding rows. Existing store tests are green. A full rescan of 500 hosts takes under 2 min. |
| 4 | Diff-based `ReplaceSnapshot`, per host | `store.go`, `collector.go` | An unchanged poll writes under 1k rows and holds the lock under 200 ms. The `HoldWriteForTest` web tests are green. |
| 5 | `pkg_changes` and `finding_life` from the deltas of steps 3 and 4, with guards and the roll-out link | new migration, `history.go`, `findings.go`, `images.go`, `store.go` | Tests: an upgrade closes the life with `fixed_by_change`. A truncated item writes a gap and no removals. Reopen within 7 days (this rule was later dropped). |
| 6 | `container_findings` + counts. `containerSide` becomes a keyset read. | migration, `combined_fast.go`, `images.go`, `assessment.go` | Equal to `listCombinedSlow` on the fixture. `/vulns` findings view p95 under 200 ms. |
| 7 | Stored flags and `tier_eff` on `finding_groups`. Drop the per-request kernel, orphan and third-party sets. | migration, `combined_fast.go`, `critical.go`, `store.go` | Equal to the oracle. `hostSide` makes at most 4 queries. |
| 8 | `tenant_id` copies, `tenant_counts`, `cve_summary`, `VerifyAggregates`. The CVE view reads the summary. | migration, `vulngroups.go`, `exploit.go`, `leak_test.go` | `Partial` is removed. CVE view without filter has p95 under 200 ms. Leak tests are green. |
| 9 | `host_rollup`. `/hosts` and the status API read it. | `status.go`, `store.go`, `overview.go`, `critical.go` | `/hosts` and status p95 under 100 ms. `status_test` and `overview_test` are green. |
| 10 | `package_names`. SQL-grouped `/containers`. | `packages.go`, `containers_inv.go` | `/packages` p95 under 200 ms with and without search. No row cap. |
| 11 | Rank keys on the proposal row | `proposals.go`, `proprank` | `/proposals` p95 under 200 ms with 500 open proposals. The rank order is unchanged. |
| 12 | Daily snapshots, MTTR, the host "Changes" tab and the CVE fix answer | migration, `history.go`, web handlers and templates | The UI can answer both questions of section 2b. The trend page takes under 100 ms. |
| 13 | Only if the bench misses: the filtered CVE summary grain, and the driver comparison | to be decided | All pages have p95 under 200 ms at 1.5M. |

Steps 1 and 2 are the cheapest. They remove the worst reads at once. Steps 3 and 4 unlock everything else. Step 5 comes early because history that nobody recorded cannot be backfilled.

## 5. Open decisions for the owner

Why: these choices need the owner. The page gives a recommendation for each.

1. **Exact patch times.** Zabbix diffs give only a window (the item interval).
   - Recommendation: add an agent item that ships the tail of `/var/log/dpkg.log`. A parser turns it into `exact_at`. Start with the window, so that step 5 is not blocked.
   - Cost: a new Zabbix item key and a parser for untrusted input.
2. **SLA limits and retention.**
   - Recommendation for the SLA limits: now 7 days, soon 30 days, plan 90 days. (These are the days allowed to fix a finding in the tiers "now", "soon" and "plan".)
   - Keep `pkg_changes` and tenant trends forever. Keep `finding_life` detail for 24 months. Keep per-host daily counts for 13 months, then weekly. This is about 3 GB of history after two years.
3. **Durability against import speed.**
   - Recommendation: keep `synchronous=FULL`.
   - `NORMAL` would speed up imports, but it can lose the last commits on a power loss. That includes an audit entry for an approval that already started a roll-out.
   - After the diff import, the speed gain is not needed.

## Owner rule 2026-11-19: SLA clock

Why: the clock decides when a finding counts as overdue. Fairness needs a clear start.

- A finding is overdue only when a fix exists. The clock starts when `fixed_version` first appeared (not at `first_seen`). A finding with no fix is never overdue.
- The clock pauses, or the finding is exempt, for `not_affected`, accepted risk and parked findings. The clock resumes when the assessment expires.
- A tier escalation (for example because of KEV) restarts the clock at the time of the escalation, for the new tier.
- This is measurement only. Nothing is enforced.
- Implemented as `[sla]` (off by default) with the limits 7, 30 and 90 days. See docs/CONFIG.md.

## Implemented: /packages statistics (migration 0046)

Why: the `/packages` page was too slow. This section records the change that was built in place of `package_names`.

The table `package_stats` replaces the planned `package_names`. It has one row for each (kind, name). The columns are: kind, name, search text, distinct versions and distinct hosts. It counts only the hosts whose list counts (current dpkg list, known language list).

- `ReplaceSnapshot` is the only writer of `packages` and `lang_packages`. It refreshes `package_stats` in its own transaction. It aggregates into a temporary table and applies only the difference.
- `Open` builds the table once when `package_stats_meta` is missing.
- There is one index for each sort key and direction (`name`, `kind`, `versions`, `hosts`). With `INDEXED BY`, they give an index-ordered `LIMIT/OFFSET` with no temporary B-tree.
- Search with 3 or more characters goes through an FTS5 trigram table (a text-search index over 3-letter pieces). Then an exact `instr` test keeps the old substring meaning. Shorter queries scan the 74k stats rows.
- The per-version breakdown of the listed names uses `packages(name, version, host)` and `lang_packages(name, ecosystem, version, host)`.

Scope: the statistics cover the whole fleet.
- The page uses them only for an unrestricted scope. It also needs the usable host sets of the request to be identical to the sets in `package_stats_meta`. Otherwise it falls back. A fallback happens when a list ages into stale between two snapshots, or when a host is outside the stats.
- Every tenant-restricted scope uses the old grouped scan over the hosts of the viewer. This takes about 270 ms at 1.5M findings when the scope is the whole fleet.
- A stats partition for each tenant is the open follow-up.

## Implemented: read-path quick wins (migration 0061)

Why: a review of the source code found cheap read fixes. They add no write work, except two small `proposal_list` index entries for each proposal change.

- `hostGroups` binds `host=?` when a host is set. Before, an `OR` on a bound parameter gave no index constraint and scanned all of `findings`.
- MCP `list_vulns` without a host reads a bounded top-N over `finding_groups` in the order of `compareFinding`. The total comes from `count_rollup` minus the groups that carry an active `not_affected` assessment. It no longer loads every finding. MCP is the interface that AI assistants use.
- The host status reads the slim `proposal_list` through `(state, updated_at)` and `(host, id)`. Before, it read the large `proposals` table. These two indexes replace the single-column ones of migration 0047.
- These readers use the read pool and never the writer connection: `/api/v1/status`, the exploit and rank provider, the daily history check (`VerifyHistory`, also asynchronous at start-up) and the extraction candidate list.
- The act-now host count takes the hosts of act-now CVEs outside tier "now" from the `ka=1` cells of `cve_agg`, as the container side does. Before, it probed every host with the full KEV/EPSS id list.
- `host_events(host_id, at) WHERE kind IN (gap_inventory, gap_scan, gone, returned)` serves the history read for date D. The query text and the index predicate share one list.
- A CR or LF character in the `/vulns` search counts as a space. Before, it took the unbounded slow path.
- Bulk assess reads `finding_groups_vulnid`.
- `ExtractionCandidates` starts from the descriptions without a valid cache entry. It probes `finding_groups_vulnid`.

The test `internal/store/read_quickwins_test.go` asserts the `EXPLAIN QUERY PLAN` of each new statement.
