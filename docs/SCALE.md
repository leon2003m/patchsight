# Scale benchmark

**Summary.**
- Decided (2026-11-19 to 2026-11-20): build a test database of up to 1.5 million findings and time the real web pages against it. The goal is every page under 200 ms at the 95th percentile (p95).
- Built: yes. The benchmark, the generator and the speed-up work exist. The final results (2026-11-20) pass every gate. Some history-page results are not measured at 1.5M yet (see "Open items").
- This page also records the steps that led there. The planning is in [SCALE-DESIGN.md](SCALE-DESIGN.md).

## Why this page exists

PatchSight must stay fast when the fleet is big. A fleet is all the hosts that PatchSight watches. The target is about 500 hosts, 100k distinct packages and 1.5M findings (host findings plus container-image findings). This page shows how to build such a database, how to time the pages, and what the results were. A developer who changes the database or the list pages needs this page. It is a developer tool. It is not part of `make check`.

Words used on this page:
- **Host**: one computer that PatchSight watches.
- **Finding**: one security problem on one host or one container image. [Glossary](GLOSSARY.md#finding).
- **Image and container**: an image is a packaged program. A container is a running copy of an image. A host can run many containers. PatchSight counts image findings separately, because one image can run in many containers. A **digest** is the unique fingerprint of one image version. [Glossary](GLOSSARY.md#digest).
- **CVE**: the public ID of one known security flaw. [Glossary](GLOSSARY.md#cve).
- **KEV and EPSS**: KEV is a list of flaws that attackers use now. EPSS is a score for how likely an attack is. [Glossary](GLOSSARY.md#kev).
- **Tenant**: one customer or group whose data stays apart from the others. [Glossary](GLOSSARY.md#tenant).
- **Scope**: the set of data that the current user may see. The zero scope matches nothing.
- **p50, p95, max**: the median time, the time that 95 out of 100 requests beat, and the slowest time. [Glossary](GLOSSARY.md#p95).
- **Gate**: a pass-or-fail limit for a measured number.
- **Tier**: the urgency class of a finding. The tier "now" is the most urgent. [Glossary](GLOSSARY.md#tier).
- **WAL (write-ahead log)**: the file where SQLite writes changes first. A **checkpoint** copies those changes into the main database file.
- **Migration**: a numbered SQL file that changes the database layout. `0050` means migration number 50.
- **Go**: the programming language of PatchSight. You need the Go tools to run the commands below.
- **Aggregate or derived table**: a small table of totals that the program computes from the big tables.
- **Wall time and CPU time**: wall time is the clock time. CPU time is the time that the processor works.
- Other terms: see [the glossary](GLOSSARY.md).

## Which results are final

The page grew over several days. Some old sections describe designs that were later replaced. Use this table to find the current truth.

| Topic | Final state |
|---|---|
| Container and CVE summary tables | The pair tables (`container_findings`, `container_finding_counts`, `cve_summary`) are gone. Migration 0050 dropped them. The image facts (`digest_counts`, `host_ids`, `cve_agg`, `count_rollup`) replace them. |
| Write gates at 1.5M | Final result: all pass (see "Quiet re-measure of the write gates"). An earlier run on a busy disk showed a failed image-generation time. |
| Read gates at 1.5M | Final result: all 312 read cases are under 200 ms p95 (worst 198.4 ms). An earlier run showed two cases at 200.5 ms and 201.8 ms. The later quiet run supersedes it. |
| Patch history at scale | Measured at 1.5M for the main tables and the host history tab. The fleet pages and the weekly rollup are measured at 300k only. |

## 1. Run the benchmark

Why: you need the numbers on your own machine before and after a change.

Requirements: the Go tools, and about 1.5 GB of free disk space for the largest database (more while building).

1. Open a terminal in the root of the PatchSight repository.
2. Run all three scales (60k, 300k and 1.5M findings):
   ```
   make scalebench
   ```
3. Or run one scale only:
   ```
   make scalebench SCALE=60k
   ```
4. Or take more timed requests for each page:
   ```
   make scalebench SCALE_RUNS=15
   ```
5. Read the result. The benchmark prints it and writes it to `SCALE_DIR/result-<scale>.md`.

Facts about the commands:
- The synthetic databases are cached in the directory `SCALE_DIR`. `SCALE_DIR` is a make variable. Its default is `patchsight-scale` in the user cache directory (`$XDG_CACHE_HOME`, or `.cache` in the home directory).
- A missing database is built first. The 1.5M database takes a few minutes to build. It is about 1.5 GB.
- The make variable `SCALE_RUNS` sets the environment variable `PW_SCALE_RUNS`. Both names mean the same thing.

**Build or time a database by hand** (the second command times a database that exists):

```
go run ./cmd/pw-scalegen -scale 1500k -db /path/scale.db
PW_SCALE_DB=/path/scale.db go test -tags scalebench -count=1 -run TestScaleBench ./internal/web
```

The option `-tags scalebench` turns on test files that are normally off. Use `make scalebench` for a normal run. Use the two commands above when you need one database in a place of your choice.

Environment variables of the benchmark:

| Variable | Meaning |
|---|---|
| `PW_SCALE_DB` | The database file to time |
| `PW_SCALE_RUNS` | Timed requests for each page and role |
| `PW_SCALE_OUT` | Markdown result file |
| `PW_SCALE_PROF` | Directory for one CPU profile for each page (for `go tool pprof`) |
| `PW_SCALE_DUMP` | Directory where the program stores the last response body of every page |
| `PW_SCALE_WRITES=0` | Skip the write-path timings. The write-path timings rewrite the database. |

## 2. What the benchmark measures

Why: you must know what each number means before you compare results.

- **Pages.** `/hosts`, a big host page and a typical host page, and `/vulns` (CVE view, per-finding view, and the filters `cve=`, `q=`, severity, fix, remote and host). Also `/packages`, `/containers` and `/proposals`. The benchmark times each page as a viewer and as an admin, with multi-tenant mode off.
  - Per page it reports: status, size, p50, p95 and max of the timed requests (after one warm-up request), bytes allocated per request, and peak resident memory (the most memory that the process holds).
  - The "flags" column names phrases such as "at least" or "was cut" that appear in the page. Such a phrase means that the view shows a partial result.
- **Write paths.**
  - Inventory refresh (`ReplaceSnapshot`).
  - Proposal rebuild (`SyncProposals` for every host).
  - Scan import of the biggest host (`SaveScan`).
  - Image scan import of the biggest image (`SaveImageScan`).
  - The prune jobs (the jobs that delete old data).
- **Size.** The database file size, the WAL size, and the generator's own write timings (`<db>.meta.json`).

## 3. The synthetic fleet

The package `internal/scalegen` fills the store through its normal write paths. These are `ReplaceSnapshot`, `SaveScan`, `SaveImageScan`, `SyncProposals`, `ReplaceKEV`, `ReplaceEPSS` and `AssessScoped`. So the triggers, the derived tables and the indexes are the real ones.

How the generator makes data:
- Package names follow a Zipf distribution. A few packages are on every host. Many packages are on few hosts.
- CVEs attach to packages in proportion to how many hosts run them.
- Each package has three versions. They give fixed and not fixed findings.
- Images range from a handful of findings to thousands.
- 1% of the CVEs are on KEV. 40% have an EPSS score.
- The seeds are fixed, so a scale is reproducible.
- Hosts spread over four tenants. Every fifth host has none.

| Scale | Hosts | Catalog (distinct packages) | Host findings | Image findings |
|---|---|---|---|---|
| 60k | 20 | 4k | about 24k | about 32k |
| 300k | 100 | 20k | about 120k | about 170k |
| 1500k | 500 | 100k | about 600k | about 830k |

Not generated: assets, language packages (pypi, npm) and advisory matches. They are small compared with the findings tables. Tenants exist only as the four groups above.

Other generator options:
- `pw-scalegen -measure` times the unchanged rescan and the partly changed rescan of the biggest image, a new host, and `VerifyAggregates`.
- `-cpuprofile` writes a CPU profile of the build.
- `-scale 1500k -history 24mo` also builds 24 months of history (see section 12).

## 4. /vulns at scale: the first summary tables (historical)

Why: this section records the first design. It is no longer current. Migration 0044 built these pair tables. Migration 0049 replaced them with the image facts (section 5). Migration 0050 dropped them (section 8).

The idea stays the same in the final design. Every `/vulns` page reads a few index ranges of derived tables. It does not aggregate the findings for each request (migration 0044, `internal/store/vulnsummary.go`). The program rewrites the derived tables in the same transaction that changes their source rows. So they are never stale. `Store.VerifyAggregates` recomputes all of them from the rows. The tests run it after every kind of write. A nightly check or a repair can call it too.

| Table | What one row stands for | Written by |
|---|---|---|
| `container_findings` | One row for each (container, image finding) of a container with a successful scan | Image scan, image scan failure, inventory refresh (hosts whose containers changed) |
| `container_finding_counts` | The pairs counted by what the page filters on, for each host | Same transaction |
| `cve_summary` | For each CVE, scope (`*` or a tenant) and filter (`all`, severity, fix, remote, location, tier): counts, histograms by tier, severity and fix kind, hosts, KEV/EPSS flags | Every write to finding groups or pairs (only for CVEs whose rows changed), feed replace, EPSS floor change, tenant change of a host |
| `count_rollup` | The two count tables rolled up for each scope | Same transactions |

Reads in that design:
- **CVE view.** `ORDER BY ... LIMIT` over `cve_summary` (the index `cve_summary_order` gives the ranking).
  - Some CVEs have an "exception row". An exception row is a CVE with one of these: a current assessment; a kernel, orphan or third-party candidate; or a container finding that is assessed or lowered by maintainer VEX. (A kernel candidate is a flaw in an inactive kernel. An orphan is a package that no software needs. VEX is a vendor statement about whether a product is affected.)
  - The program corrects the exception CVEs from the histograms and merges them in Go.
  - Counts, the act-now headline and the CVE total are exact at any scale. There is no row cap and no "at least". ("Act-now" is the list of findings that need action at once.)
- **Findings view.** One ordered read for each side (host groups, container pairs). The program merges the two and cuts to the page. `page=`, `per=` and every sort header work over all rows.
- **Filters without a summary row.** These are search text, host, vector, impact, several filters together, and parking with parked groups. They aggregate from the rows in SQL. The container side works for each image digest, multiplied by the containers that run it.

Cost: `container_findings` has one row for each container that runs an image. A big image on many containers dominates the database size. In the 1.5M fleet this was 4.9M pairs and about 2.5 GB with indexes. An image scan also rewrites its pairs.

## 5. Image facts (migration 0049, step 1 of the container-finding redesign)

Why: a container finding is "image finding times container". The program keeps the facts of a digest once, and multiplies them by the number of containers that run the digest. This saves a lot of space (`internal/store/imagefacts.go`).

| Table | What one row stands for |
|---|---|
| `digest_counts` | For each digest: its findings counted by tier, severity, remote, impact, vector and fix (only while the last scan succeeded) |
| `host_ids` | Stable small host numbers (never reused) |
| `cve_agg` | One row for each (scope, CVE): the scalar columns of the old `dim='all'` row, plus `cells`. `cells` holds the exact per-host counts, packed as delta varints (`cells.go`). A delta varint is a small number that stores the difference to the one before. |
| `count_rollup` | As before, but now kept by signed deltas (+1 and -1 changes). It no longer rebuilds the whole fleet. |

Every write builds a batch of signed deltas (`aggBatch`) and flushes the batch once. These writes are: image scan, scan failure, host scan, inventory refresh with a tenant move or a gone host, prune, and KEV/EPSS refresh. So the cost depends on what changed. It does not depend on the fleet size.

- `SaveImageScan` writes only the rows that differ. An unchanged rescan touches no summary row.
- Sort side data: `finding_groups.vrank` and the table `cve_sort` (one row for each `cve_agg` row: the sorted package names, the first one, their number, the lowest vendor or VEX rank) serve the sorts Packages, Vendor says and Vendor and VEX. The table `container_seen` has one row for each container finding with its first seen date as text, for the First seen sort. They are written in the same transactions as the tables above, and `VerifyAggregates` checks them too.
- `VerifyAggregates` is the independent check. It builds the pairs with the plain join of containers, image scans and image findings. It recomputes `digest_counts`, `count_rollup` and every `cve_agg` row (decoded cells, tenant membership of every host number). Then it compares with the stored values.

## 6. Image facts, step 2: the reads

Why: after step 1, the pages must read the new tables only.

No read uses `container_findings`, `container_finding_counts` or `cve_summary` any more. So `Store.SetLegacyPairs` defaults to off (and `pw-scalegen -legacy-pairs` too). The switch and the old tables stayed for the oracle tests until step 3 dropped them. (An oracle test compares a fast result with a slow, simple result.)

Every container read starts from the scoped edges. An edge links a digest to the containers of the hosts in scope (`imageedges.go`). A digest without an in-scope edge counts zero times. The tenant comes only from `hosts.tenant_id`. The zero scope matches nothing.

- **CVE view.** The rows come from `cve_agg`.
  - Without a filter, the stored scalar columns are ordered and cut in SQL. The `OFFSET` runs over the base order. The program merges the exception CVEs in Go. The window is `[offset - E, need)` of the base rows. Here `E` is the number of exception CVEs and `need` is the number of rows the page needs.
  - A filter on severity, fix, remote, location, priority, vector or impact (in any combination) works on the cells of each row. It makes one pass over the bytes (`vulnagg.go`). The same is true for several tenants. Several tenants add up, because one host belongs to one tenant.
  - Search text, host, parking and similar filters use the live path as before.
- **Findings view.** The list is a sequence of blocks in the order of the sort (`combined_window.go`, `combined_pick.go`).
  - The block order depends on the sort: class then host (default, priority, severity), host then class (host sort), one CVE (id sort), or one package.
  - Both sides count their stream rows for each class or host (`count_rollup`, the count tables, and `digest_counts` times the edges).
  - The program skips whole classes or hosts before the page by arithmetic. It reads only the blocks of the page. It merges the first k rows of each side, from `finding_groups` and from `containers x image_findings`.
  - Exception rows (assessed, VEX-lowered, kernel and other candidates) are counted in their real state. The block reads leave them out. A pair has the identity (host, container, image finding rowid).
  - The last page costs what page 1 costs.
- **Act-now hosts.** They come from the cells of the CVEs on KEV or above the EPSS floor (`cve_agg.ka`), and from `digest_counts` of the tier-now rows.
- **Diagnostic command.** `patchsight diag cve-agg -db FILE [-scope SC] CVE-ID...` decodes the cells of a CVE. It is read-only (`mode=ro`).

Test command:

```
go test -tags scalebench -run TestScaleVulns ./internal/web
```

It uses `PW_SCALE_DB`, `PW_SCALE_RUNS`, `PW_SCALE_OUT` and `PW_SCALE_ONLY`. It times these cases:
- both views;
- every sort in both directions at page 1, page 50 and the last page;
- each filter alone and two filters together;
- `q=`, `cve=` and `host=`;
- a global admin and a single-tenant viewer.

The test fails when a case is at or above 200 ms at p95.

## 7. SQLite write-ahead log settings

Why: large transactions write the same pages twice, unless the checkpoint interval is large.

- The WAL checkpoint interval is 25000 pages. The variable `PW_SQLITE_WAL_PAGES` overrides it. With the SQLite default, every large transaction checkpoints. Then the summary pages that every image scan dirties are written twice each time.
- `journal_size_limit` is 256 MB.
- The collector cycle and the scanner pass end with `PRAGMA wal_checkpoint(PASSIVE)` (`Store.Checkpoint`).
- The program uses PASSIVE and not TRUNCATE. TRUNCATE takes the writer lock. It waits for every open reader, for up to the busy timeout. That would stall the UI. PASSIVE never waits. Once it has folded the whole log back, the next commit restarts the WAL, and the size limit cuts the file.

## 8. Image facts, step 3: the pair tables are gone

Why: step 2 stopped all reads of the pair tables. Step 3 removes the tables and the dead code that kept them current.

Migration 0050 drops `container_findings`, `container_finding_counts` and `cve_summary`, with their indexes.
- The program removes `Store.SetLegacyPairs`, every write path that kept those tables current (pair rebuilds, per-CVE summary recomputation, the touched sets), and `pw-scalegen -legacy-pairs`.
- `internal/store/vulnsummary.go` keeps only these parts: the tier and severity SQL helpers, the aggregate refresh hooks, the EPSS floor state, `VerifyAggregates` and the count-rollup read helpers.
- Nothing else was dropped. These tables stay live: `finding_groups`, `finding_group_counts`, `count_rollup`, `summary_state`, `digest_counts` and `cve_agg`.
- The oracle is `VerifyAggregates`. It compares a plain join of containers, image scans and image findings against `digest_counts`, `count_rollup` and every `cve_agg` row.
- The random-event test now runs `VerifyAggregates` after every step, without the legacy variant.
- A migration test upgrades a database that has every migration except 0050 (with data in the pair tables). It checks three things: the tables and indexes are gone, the data is kept, and `VerifyAggregates` finds no difference.
- The migration is forward-only. An older release refuses the migrated database. So a rollback means the old image plus the database backup.

Measure at 1.5M findings (`pw-scalegen -scale 1500k -measure`, from 18:41 to 18:47). Other jobs on the host caused I/O pressure (`some avg60`, the share of time that tasks waited for disk) of about 5.

| Operation | Measured | Gate |
|---|---:|---:|
| Image generation | 87.7 s wall, 35.2 s CPU | 40 s or less (the wall time misses under shared disk load, as on 2026-11-20; the CPU time is unchanged) |
| New-host SaveScan | 0.197 s | 0.40 s or less |
| Unchanged host SaveScan | 0.087 s | 0.30 s or less |
| Biggest image unchanged (median) | 0.067 s | 0.30 s or less |
| Biggest image 10% changed (median) | 0.369 s | 0.50 s or less |
| Biggest image changed back (median) | 0.425 s | none |

- `VerifyAggregates` found no difference (it ran for 104 s).
- The database file was 1.9 GB after the build (no WAL left).
- The write paths already ran without the pair tables by default since step 2. So these timings equal the timings of the step 2 runs (34.6 s CPU for generation, 0.176 s for a new host).
- Step 3 removes the tables, their schema and the dead code. It also removes the 2.5 GB of pair rows and indexes. Databases that were upgraded from before step 2 still carried them until the migration dropped them.

## 9. Background jobs that must not hold the writer

Why: SQLite has one writer. A long background job blocks every user write.

- **`PruneScans`** (runs every minute). It looks up gone hosts by name with a loose scan over the host-leading indexes (indexes that start with the host). A loose scan jumps from one distinct value to the next. It deletes with `WHERE host=?`. With nothing gone, it writes nothing. For 300 hosts with 300 findings each, it took 1.3 ms. The old fleet-wide `NOT IN` deletes took 35 ms (`BenchmarkPruneScans` and `BenchmarkPruneScansOld`).
- **`PruneCVEText`** (runs daily). It prunes the description and precondition cache with `NOT EXISTS` on `finding_groups_vulnid`.
- **Advisory matcher.** It rewrites only the groups of the hosts that it touched (`host IN (...) AND ecosystem=?`). No index starts with `ecosystem`.
- **History prune.** The index `fl_closed` (migration 0062) serves the delete of closed lives. `history_state.daily_thinned_through` is the lower bound of the daily-count thinning.
- **Unchanged image rescan.** A rescan with no difference does not rewrite `image_summary` or the rollups of the hosts that run the digest.

## 10. SQLite memory sizing

Why: a small database must not hold memory that it can never fill.

The page cache of every connection and the memory map (mmap) follow the size of the database file. They do not use fixed values. mmap maps the file into memory for fast reads.

| Setting | Default | Floor | Ceiling | Override variable |
|---|---|---|---|---|
| Writer page cache (one connection) | 1/4 of the DB file | 32 MiB | 256 MiB | `PW_SQLITE_WRITER_CACHE_MB` |
| Read-pool page cache (each connection) | 1/16 of the DB file | 8 MiB | 64 MiB | `PW_SQLITE_READER_CACHE_MB` |
| mmap | 2 x the DB file | 256 MiB | 2 GiB | `PW_SQLITE_MMAP_MB` |

The read pool is the group of read-only database connections that serve the pages.

- The writer applies its cache size again after the migrations at start-up. The migrations may have created or grown the file.
- The program takes the sizes when it opens a connection. A database that grows a lot gets bigger caches at the next restart.
- The ceilings equal the former fixed values. The 1.5M-finding database (several GB) gets the ceilings.
- mmap is file-backed. It shows up as shared or cached memory, not as anonymous memory. The page caches are anonymous, but they grow only as pages are touched.

## 11. Seen, package and search read paths

Why: the "seen" sort, the package sort and the search needed their own speed-ups.

**Seen pagination.** "Seen" means the date when PatchSight first saw a finding.
- Migration 0055 splits the host count rows by `first_seen`. It indexes the date on `finding_groups`.
- Seen pagination skips complete dates by their counts. Then it uses the existing urgency buckets within one date.
- Exceptions are subtracted from their original date. They are added back in their effective state.

**Package pagination.**
- It starts with one package name. It grows its counting batch up to 256.
- It fetches small adjacent package blocks together.
- Deep pages within a large package use class and host counts. They do not load every row before the page.
- CVE package descriptions are deduplicated in SQL. This applies when no vendor verdict or host exception needs individual host rows.
- Image package and VEX summaries sum digest weights in SQL. This reduces the rows sent across the driver.
- Migration 0057 replaces the CVE index with `(vuln_id,pkg,vex_status,digest)`. The widest CVE pages can then read their package and VEX descriptions from the index.

**Search.**
- Migration 0056 adds a trigram FTS dictionary of distinct `(CVE, term)` pairs. FTS is full-text search. A trigram index splits text into pieces of three letters. The dictionary is shared across hosts and image digests.
- Search terms include CVE IDs, titles, host binary lists and source names, and image package names.
- FTS only limits the candidate CVEs. The existing literal `LIKE` predicates and the host-derived tenant scope still check every result.
- Queries shorter than three characters keep the `LIKE` path. A trigram needs at least three characters.
- Scan transactions add new terms. They deduplicate image terms across each write batch. Old terms can remain as false positives.
- `VerifyAggregates` checks live-term coverage and the external-content FTS index.
- Title changes can make this dictionary grow over time. It has no automatic compaction policy today. Many distinct first-seen dates can also increase the count rows.

### 1.5M validation (2026-11-20)

Why: this run checks the read paths of section 11 at full size. A later quiet re-measure supersedes the failed items (see below).

The FTS phrase was bound at `?20`. Then a fresh 500-host build ran with `-measure` and `PW_SCALE_RUNS=15`. It measured all 312 read cases.
- The run began after 04:45 Europe/Berlin. 45 GB were free on `/home`.
- The run held a machine-wide lock (`flock`, a file lock) on `scalegen.lock`, in a temporary directory in the user cache.
- The database stayed in that directory. The team deleted it with its WAL, SHM (shared memory file), metadata and snapshot right afterwards.

Two read cases exceeded the 200 ms p95 gate:
- admin CVE hosts ascending on the last page (200.5 ms);
- admin findings package descending on page 1 (201.8 ms).

All tenant cases passed. The table shows the maximum p95 over the related cases (both directions and all measured pages, except where stated):

| Case | Admin p95 ms | Tenant p95 ms |
|---|---:|---:|
| Findings seen (deep pages) | 115.5 | 111.6 |
| Findings package | 201.8 | 113.1 |
| CVE hosts | 200.5 | 117.7 |
| CVE findings | 198.3 | 135.3 |
| Common-package search, CVE | 93.8 | 44.3 |
| Common-package search, findings | 190.5 | 114.7 |
| CVE fix=none page 1 | 106.9 | 72.8 |
| Findings fix=none page 1 | 110.4 | 96.5 |

Write gates on the same fixture (test data set):

| Operation | Measured | Gate | Result |
|---|---:|---:|---|
| Image generation (wall) | 73.625 s | 40 s or less | FAIL (busy disk; see the quiet re-measure) |
| New-host SaveScan | 0.176 s | 0.40 s or less | PASS |
| Biggest-image unchanged rescan (median) | 0.064 s | 0.30 s or less | PASS |
| Biggest-image 10% changed rescan (median) | 0.374 s | 0.50 s or less | PASS |

More facts from this run:
- Image-generation CPU time was 34.641 s.
- Unchanged host SaveScan took 104 ms. Changed-back image rescans had a 409 ms median.
- `VerifyAggregates` found no difference (97.565 s).
- `EXPLAIN QUERY PLAN` keeps `vuln_search VIRTUAL TABLE INDEX 0:M1` for the CVE and findings host and image predicates with bound input. Host queries use `finding_groups_vulnid`.
- Regression tests cover quote and wildcard literals, all tenant scopes including the empty scope, and argument-slot preservation.
- `make check` passed (vet, race tests, staticcheck, gosec, govulncheck; no vulnerabilities found). `TMPDIR` and `STATICCHECK_CACHE` pointed to a temporary directory in the user cache. The reason: the default staticcheck cache is read-only.

The storage figures below come from before the parameter-only follow-up. We keep them as the schema storage measurement.

Database storage in bytes (`dbstat`, on the same fresh fixture). "Added bytes" is the size that the new schema adds, compared with an old-schema copy of the same live data:

| Object | Size | Added bytes |
|---|---:|---:|
| finding_groups_seen | 26,988,544 | 26,988,544 |
| image_findings_vuln replacement | 103,292,928 | 12,087,296 |
| vuln_search_terms unique index | 8,167,424 | 8,167,424 |
| vuln_search_data | 10,555,392 | 10,555,392 |
| vuln_search_idx | 24,576 | 24,576 |
| vuln_search_docsize | 1,503,232 | 1,503,232 |
| vuln_search_config | 4,096 | 4,096 |
| finding_group_counts_host | 4,390,912 | 532,480 |
| finding_group_counts_tier | 4,497,408 | 487,424 |
| vuln_search_terms data | 7,385,088 | 7,385,088 |
| finding_group_counts data | 12,644,352 | 4,210,688 |

- The replaced CVE index was 91,205,632 bytes.
- The added live storage totals 71,946,240 bytes.
- The file grew from 2,015,887,360 to 2,089,046,016 bytes (+73,158,656, including allocation and free pages).
- The team deleted the scale database and its side files after the measurement.
- The follow-up read and write gate results above supersede the earlier timing claims. At that time, the image wall-time gate and two admin read cases were still over budget. The quiet re-measure below shows them within budget.

### Remaining SQL parameters (2026-11-20)

Why: a literal value inside a SQL text stops SQLite from reusing a plan. A bound parameter avoids this.

The second parameter follow-up removes `sqlLiteral`.
- Host and image package blocks and the selected seen date bind at `?21`.
- Both seen-count and shared parking cutoffs bind at `?22`.
- Seen-count priority and package-walk limits are bound too.
- The shared cutoff binding reaches the CVE row and count paths as well.
- `TestSeenPackageBoundPlans` compares the complete `EXPLAIN QUERY PLAN` output with the former constant predicates, for admin and tenant scope. The plans are identical:
  - seen streams use `finding_groups_seen`;
  - package counts use `finding_groups_pkg`;
  - fine package fetches use `finding_groups_order`;
  - image package streams use `image_findings_pkg`.
- The small seen-count scan and the existing temporary sorting steps are unchanged.
- Quoted package names are covered by the large-window row oracle test.

A fresh 1500k fixture had 600,553 host findings and 827,474 image findings. It measured the seen and package sorts with `PW_SCALE_RUNS=15`. It ran admin and tenant, both directions, and pages 1, 50 and last. The last page had 55,145 rows for admin and 9,487 rows for the tenant. All 24 cases passed the strict 200 ms p95 gate:

| Direction | Page | Seen admin p95 ms | Seen tenant p95 ms | Package admin p95 ms | Package tenant p95 ms |
|---|---|---:|---:|---:|---:|
| asc | 1 | 84.3 | 61.2 | 119.4 | 81.1 |
| asc | 50 | 104.2 | 59.5 | 138.0 | 88.9 |
| asc | last | 145.7 | 86.8 | 130.1 | 97.8 |
| desc | 1 | 120.0 | 88.8 | 181.0 | 96.0 |
| desc | 50 | 118.5 | 85.9 | 139.0 | 112.5 |
| desc | last | 99.8 | 65.0 | 111.9 | 98.1 |

- The build began at 05:52 Europe/Berlin. 44.3 GiB were free. I/O `some avg10` was 0.03. The build ran under the machine-wide `scalegen.lock`.
- After the build, the reads waited until I/O `some avg10` was 2 or less.
- The fixture stayed in the temporary directory in the user cache. The team deleted it with WAL, SHM, metadata and snapshot right after the reads, at 05:57.
- These results supersede the earlier seen and package read measurements only. The team did not measure the earlier write and CVE-host results again.
- `make check` passed after this follow-up: vet, the full race suite, staticcheck, gosec and govulncheck (no vulnerabilities found). `TMPDIR` and `STATICCHECK_CACHE` pointed to the temporary directory in the user cache, as above.

### Quiet re-measure of the write gates (2026-11-20) — final result

Why: the 73.6 s image-generation figure above came from a busy disk. A quiet re-run shows the real speed.

A re-run of the same build at 06:25 started after I/O `some avg10` dropped below 2. It passed every write gate:

| Operation | Median of 3 runs |
|---|---:|
| Image generation | 32.8 s wall (34.3 s CPU) |
| New-host SaveScan | 179 ms |
| Unchanged host | 85 ms |
| Biggest image unchanged | 74 ms |
| Biggest image 10% changed | 376 ms |
| Biggest image changed back | 435 ms |

A separate 15-run read pass kept all 312 read cases under 200 ms p95 (worst 198.4 ms). So the two admin cases that the 1.5M validation listed as over budget are within the gate as well. The margin is thin.

## 12. Patch history at scale (docs/HISTORY-DESIGN.md, step H6)

Why: patch history adds large tables. We must check that they are small and fast enough. Patch history records which package changes fixed which findings, and when. The design is in [HISTORY-DESIGN.md](HISTORY-DESIGN.md).

The command is `pw-scalegen -scale 1500k -history 24mo`. It builds the fleet with history capture on. Then it writes 24 months of history directly into the history tables. It does not replay imports. The code is in `internal/scalegen/history*.go`. It writes:
- closed finding lives, with the package changes that fixed them;
- background package changes (40 per host and week);
- host events;
- 14,892 retired image digests, whose lives are copies of the lives of their successor;
- container deployment chains;
- the daily snapshots.

The data is consistent with the current state, so `VerifyHistory` passes on it.

During generation, the writer uses `synchronous=OFF` and an in-memory journal (`Store.SetBulkLoad`). The program restores the production settings (WAL, FULL) before the report. So the read timings are representative. The generation timings in the build log are not write-path numbers.

Result at 1.5M findings and 24 months. The build took about 8 minutes (seeding itself 5.5 minutes). The table compares the size with indexes against the estimate of design section 1 of HISTORY-DESIGN.md (base size plus MB per month for 24 months):

| Table | Rows | MB | Estimate MB |
|---|---|---|---|
| `image_life` | 10,415,429 | 1932 | 1690 |
| `finding_life` | 1,668,823 | 342 | 490 |
| `pkg_changes` | 1,946,309 | 323 | 408 |
| `daily_host_counts` | 6,408,531 | 114 | 78 |
| deploys, events, activity, daily_counts, transitions | 463k | 12.5 | 48 |
| history total | | 2727 | |

- `image_life` is the biggest table, as predicted. It has 14,892 retired digests of about 700 lives each. The design assumed 600 digests with 1,400 findings, and half of them replaced each month. That gives the same row count.
- `daily_host_counts` is above the estimate. The seeded host has about 15 count rows per day over 395 daily days.
- The database file is 4.9 GB. The history uses 2.7 GB of it.

Date-D reads (`Store.HistoryAsOf`) answer "what was the state on day D?". The benchmark ran 20 times at random dates over the 24 months. The target is p95 under 200 ms. The team needed no extra index. "Known" and "exposed" are two modes of the read. "Known" counts what PatchSight knew on that day. "Exposed" counts what was present on that day. [HISTORY-DESIGN.md](HISTORY-DESIGN.md) defines both.

| Read | Mode | p95 ms |
|---|---|---|
| Widest host CVE, fleet, All scope (228 rows) | known / exposed | 21.5 / 23.3 |
| Widest host CVE, one tenant | known / exposed | 7.2 / 8.6 |
| Widest image CVE, fleet (1,720 rows) | known / exposed | 29.1 / 26.3 |
| Biggest host x widest CVE | known / exposed | 3.8 / 4.9 |
| Biggest host x widest image CVE | known / exposed | 3.6 / 3.1 |

`make scalebench` now also prints the size of each table (the 15 largest) for every scale. For a database with history, it prints the reads above and the `VerifyHistory` result.

An earlier limit is gone. `SnapshotDaily` read the per-host container counts from the pair tables. `VerifyHistory` then reported one violation without them. Now the daily job reads the image-facts counts.

### Host history tab (step H7)

`make scalebench` on a database with history also times `/hosts/<biggest host>/history` over the whole recorded range. It uses the HTTP handler. It times:
- every sort key of the three tables, in both directions;
- page 1 and the last page, at 500 rows per page;
- the Host x CVE answer.

The setting: 1.5M findings and 24 months. The biggest host has 4,074 package changes, 7,193 finding events, and 32 container and host events. The benchmark ran each case 7 times, as a viewer:

| Case | p95 ms |
|---|---|
| Default order, page 1 | 10.8 |
| Package changes, every sort, both directions, page 1 / last page (82) | 10.8 to 14.5 / 12.0 to 20.5 |
| Finding events, every sort, both directions, page 1 / last page (144) | 7.4 to 9.9 / 13.1 to 15.5 |
| Containers and host events, every sort, both directions | 10.1 to 11.5 |
| 500 rows per page (package changes / findings) | 14.3 / 16.6 |
| Host x CVE answer (`Store.HistoryHostCVE`) | 4.3 |
| CVE page of the host with the Host x CVE section | 82.7 |

No new index was needed.

Note for developers: the generator exits with code 1 because of a known daily-count violation. It then writes no `<db>.meta.json` file. For the history cases, an empty `{}` file with that name is enough. Create the file by hand only when you run the history cases on a database that the generator did not finish.

### Fleet pages: weekly changes and trends (step H9)

`/history/changes?week=` and `/history/trends?range=` are timed by `make scalebench` on a database with history. The benchmark runs them as a global admin and as one tenant. It times four weeks of the range, every sort key of both tables in both directions, 500 rows per page, and every trend range. It also times the store reads alone.

Migration 0059 adds three partial indexes (`host_events_rollout`, `host_events_gaps`, `dhc_actnow`). It makes no other schema change.

First run: 1.5M findings, 24 months (500 hosts, 1.9M package changes), 7 runs each. The machine was busy (load average 6 to 15). The H7 tab cases ran 3 times slower than in their own section in the same run. Read these numbers as an upper bound. This run was **before** `dhc_actnow` existed:

| Page | Admin p95 ms (worst case) | Tenant p95 ms (worst case) |
|---|---|---|
| Weekly changes, any week or sort | 137 | 270 (one outlier; next 108) |
| Trends 30d / 90d / 180d / 365d | 7 / 20 / 44 / 93 | 10 / 32 / 73 / 120 |
| Trends all (104 weeks) | 160 to 195 | 193 to 221 |

All cases were under 200 ms, except the tenant "all" range (up to 221 ms). The per-week act-now count scanned one day of `daily_host_counts` for each week (16k rows times 104 weeks). The team then added the partial index `dhc_actnow(day, host_id) WHERE tier_rank = 0`. It reduces the scan to the act-now rows only.

The team deleted the 1.5M database after the run and did not rebuild it (disk space). So the effect of that index at 1.5M is not measured. At 300k (100 hosts, 390k package changes), with the index:

| Read | p95 ms (admin / tenant) |
|---|---|
| `HistoryWeek` (main table) | 0.4 / 0.3 |
| `HistoryWeekPackages` (page 1, grouped in SQL) | 11.4 / 10.3 |
| `HistoryTrends` 90d / all | 5.4 / 55.9 (admin) |
| Page weekly changes, worst case | 18.5 / 16.8 |
| Page trends 30d / 90d / 365d / all | 2.4 / 10.0 / 23.3 / 38.8 (admin) |

Open item: the design targets are 40 ms for the main table, 120 ms for the package table and 30 ms for trends.
- The targets hold for the main table (the store read is under 1 ms at 300k).
- They hold for trends up to 90 days.
- The package table needs a new measurement at 1.5M on a quiet machine.

#### Weekly rollup for the long trend ranges

Why: the long trend ranges read many daily rows. A weekly rollup (one row for each week) reads far fewer rows.

Migration 0060 adds `weekly_host_activity(week, host_id, opened, fixed)`.
- Triggers keep it exact. The triggers fire on insert, update and delete of `daily_host_activity`. So the upserts of the write paths and the recount are covered. A trigger is code that the database runs by itself when a row changes. An upsert is "insert, or update when the row exists".
- A backfill in the migration fills it with old data.
- `HistoryTrends` reads it instead of the daily table. It uses the same scope join through `hist_hosts`. So a host that changes tenant takes its history with it.
- `HistoryTrends` counts the act-now hosts of all snapshot days in one grouped query. Before, it used one query for each week.
- `VerifyHistory` compares the rollup with the daily sums.
- `TestHistoryTrendsWeeklyRollup` compares the new read with the old daily SQL. It uses random writes, a recount, a tenant move, several scopes and range edges.

Setting: 300k findings, 24 months (100 hosts, 69k activity rows, 9.9k weekly rows), 15 runs, busy machine, same database before and after. Page p95 in ms, admin / tenant:

| Trends range | Before | After |
|---|---|---|
| 30d | 4.0 / 3.5 | 2.8 / 1.8 |
| 90d | 10.5 / 7.5 | 4.9 / 6.4 |
| 180d | 17.0 / 17.1 | 8.1 / 8.7 |
| 365d | 35.1 / 31.0 | 24.7 / 19.7 |
| all | 36.9 / 34.3 | 22.4 / 22.9 |

- The store read `HistoryTrends all` took 38.6 / 44.4 ms before and 19.1 / 19.1 ms after.
- Two parts are left. The first is the `daily_counts` read: about 60 rows for each snapshot day, 3 to 9 ms for all 24 months, linear in the history length. The second is the rendering of the 104-week page. The activity part is now 0.4 ms.
- Extrapolation to 1.5M: the activity rows are 5 times more, with 500 hosts, and `daily_counts` has the same size. The part that grew with the findings is gone. So the expected p95 for the `all` range is about 30 to 45 ms (before: 160 to 221 ms measured). Not measured yet.
- The weekly changes tenant outlier of 270 ms did not repeat. The worst tenant p95 over all 40 cases is 12.5 ms (store reads 0.3 ms and 10 ms). It was load noise from the first run.

## 13. list_fix_actions memory (MCP tool)

The tool `list_fix_actions` (docs/MCP.md) answers "what can be fixed now, on which host" for the whole fleet. Its memory does not grow with the number of findings. This section says how.

### The model: fold while reading

- **Host findings are read for a few hosts at a time.** `store.FixHostBatches` reads the findings of 8 hosts, hands them over, and reads the next 8 (6 batches at the same time). The caller turns them into action rows and drops them. A batch holds about 2 KiB for each finding of its hosts. Nothing holds all findings.
- **Image findings are read for a few digests at a time.** `store.FixContainerBatches` reads the findings of 8 images in a slim form (`FixImgFinding`: id, CVE, package, severity, tier). A container only says which of them it skips (assessed, lowered by maintainer VEX) and which findings it has in another state (`FixCtr`). The facts of an image are computed once and shared by its containers. The data of the containers and of their hosts is small and is read once.
- **The snapshot is one small record per host.** It holds the number of actions of the host for each bucket and tier, and the freshness data of the host. That is about 500 bytes for each host. No row is in it. The cache holds at most 8 snapshots and 16 MiB, the oldest first, for 30 seconds.
- **A page is built again for the hosts it reaches.** The page needs the total (from the counts) and the first rows after the cursor, in the order host, location, name. The code takes the hosts from the cursor on, skips hosts without a matching action, and builds the rows of 4 hosts at a time (then more) until the page is full. This is the same fold as the cold call, for those hosts only (`FixCandidatesQuery.Hosts`). The snapshot keeps the rows of the last built hosts (at most 3,000 rows), so the next page of the same host costs nothing. A small answer is kept completely.
- **Consequence.** Memory depends on the size of a batch, the actions of one page and the number of hosts. A page can differ a little from the counts when the data changes in the 30 seconds between the snapshot and the page. The rows are checked against the filters again, so a page never shows an action that does not match.
- **KEV and EPSS** are read for the CVEs of each batch, not once for the fleet.
- **The funnel** (the do-now units of /vulns) is read once, as the units only. For one host the SQL uses a plain host equality, so the index serves it.

### Hard limits

A call fails with a clear error ("too many open findings for one answer: pass host ... to narrow it") when it would read more than 20,000,000 host findings or 5,000,000 image findings. These limits are `store.FixMaxHostFindings` and `store.FixMaxImageFindings`. They are a safety net far above the design target (1.5M findings), not a working limit. The test `TestFixTooLargeIsClearError` lowers them and checks the error.

### Measured

Method: `TestPerfFixActionsFleet` (PW_PERF_DB, PW_PERF_POOL=8). Cold means the first call after the start, all hosts, 200 rows. "Peak live heap" is the highest heap that a garbage collection marked as live during the call (Go `runtime/metrics`, `/gc/heap/live:bytes`). The benchmark prints it with every cold call. PW_PERF_REPS=n repeats the cold call.

Machine load (`uptime`, 16 cores) is given with every group. Other jobs ran at the same time, so the times are higher than on a quiet machine.

**200-host fixture** (57,000 host findings, 149,000 container findings), read pool of 8, load 15. "Before" is the code of section 13 as first written (the whole list built, rows kept in the cache), measured at load 17.

| Case | Before | After |
| --- | --- | --- |
| cold, all hosts: time | 0.76 s | 0.26 s |
| cold, all hosts: allocated | 373 MiB | 390 MiB |
| cold, all hosts: peak live heap | 110 MiB | 28 MiB |
| cold, one tenant: time / peak live heap | 244 ms / 35 MiB | 134 ms / 25 MiB |
| cold, one host: time / allocated | 27 ms / 16 MiB | 20 ms / 16 MiB |
| next page | 13 ms | 10 ms |

**Generated fleet of 1.5M findings** (`pw-scalegen -scale 1500k`: 500 hosts, 600,553 host findings, 827,474 image findings, 2,076 containers; 85,510 actions), read pool of 8.

| Case | Result | Load |
| --- | --- | --- |
| cold, all hosts, first page (database file not in the page cache) | 3.4 s | 15 |
| cold, all hosts, first page (file cached) | 1.7 s | 12 |
| cold, all hosts: allocated / peak live heap / peak heap in use | 2.2 GiB / 80 MiB / 140 MiB | 12-15 |
| cold, one host (5 runs) | 38-54 ms (median 45 ms) | 12 |
| next page | 7-10 ms | 12-15 |

The target for this fleet was a first page in 3 s or less with a peak live heap of 300 MiB or less, and one host in 50 ms or less. The heap and the one-host time are met. The all-hosts time is met when the database is in the page cache (1.7 s) and missed by 0.4 s on the first run after a cold start under heavy load and a read limit (3.4 s). Most of the time is SQLite reading and scanning the rows (about 55% of the CPU time), so it follows the I/O speed. The memory is about 40 times smaller than reading everything first would need for these findings. The allocated size is high (2.2 GiB), but it is garbage that is freed at once: the live heap stays at 80 MiB.


### What is not solved

- The image findings are read in slim rows, 8 images at a time. A very large image (hundreds of thousands of findings) still makes one big batch.
- The cold call reads every finding once (the counts need them). Its time grows with the findings: about 1.9 s for 1.5M findings. A pre-computed count table would make it faster. That is not built.
- The test `TestFixColdAllocationBounded` runs on the small fleet. It catches a return to one copy of the findings per container. It does not catch a slow growth.

## 13. Scale pass of 2026-11-28 (branch perf/vulns-scale)

Why: the `/vulns` pages were made fast on the 200-host fixture, but nobody had timed them on the 1.5M fleet. This pass measured and profiled them there.

How it was measured: `TestPerfScalePaths` (set `PW_PERF_SCALE_DB` to a database that `pw-scalegen -scale 1500k` built). It requests 170 pages as an admin: one warm-up request, then the median of 3. `PW_PERF_CPU` writes a CPU profile. The 200-host numbers come from `TestPerfFleet200` and `TestPerfVulnsSort` (`PW_PERF=1`). Load average was 2 to 4 for the runs below.

What the profile showed:
- Every `/vulns` page spent 1.0 s in the funnel (the "Do now" box). The funnel rebuilt the update units from 600k groups on each request and read 118k digest rows for the severity counts.
- `image_findings.tier_rank` was a virtual column. Each scan of the table computed it again (0.65 s for 827k rows).
- The package overview read every finding row and tested each row for assessments and system containers (0.6 s).
- The packages search read the whole finding list of the search text to count open vulnerabilities for 100 names (3.8 s).

What was changed (all output stays the same, the oracle tests pass):

| Change | Where | How it is verified |
|---|---|---|
| Table `funnel_units`: one row for each update unit of the funnel, with its member groups (migration 0081). Written in the transaction of every group write of a host, rebuilt when KEV, EPSS or the EPSS floor change and at start. Units that hold an exception group are computed from their members at read time. | `funnel_units.go` | `VerifyAggregates` recomputes the table. `TestFunnelUnitsEqualLive` compares it with the old live computation for four scopes and six host filters. `TestFixCandidatesEqualsOld` uses the live computation as oracle. |
| The funnel severity counts of a whole scope come from `count_rollup`. | `funnel.go` | `TestFunnelSeveritiesRollupEqualsCountTables` |
| `image_findings.tier_rank` is STORED (migration 0080, table rebuilt). Searches use the column instead of the expression. | migration 0080, `vulnlive.go` | all oracle tests, `TestIntegMigrations*` |
| The image rows of a search are summed in Go from one packed integer, not grouped by nine columns in SQL. | `vulnlive.go` | combined and CVE oracle tests |
| The package vulnerability map probes the small system-container set and the assessments (correlated test). | `packages.go` | package tests |
| The hint "N open vulnerabilities" on the packages search reads the stored groups for the 100 names of the page. | `packages_hint.go` | `TestOpenGroupsByPackageEqualsFindingList` |
| The vendor rank of the explicit rows is read by primary key. The VEX class sizes use a plain status count. | `combined_keyed.go`, `combined_keyclass.go` | `TestVexRankOfStatusEqualsSQL`, sort tests |

Tried and dropped: a covering index on the findings for the package map made that read 3 times faster, but every scan write 30% slower (SaveScan of the big host 395 ms against 300 ms). The write budget is 20%, so it was removed.

Results at 1.5M (admin, ms, median of 3). The first column is the 200-host fixture with the new code.

| path | 200 hosts new ms | 1.5M old ms | 1.5M new ms | 1.5M / 200 |
|---|---|---|---|---|
| `/vulns?view=findings&q=lib&sort=vex` | 978 | 10212 | 5736 | 5.9 |
| `/vulns?view=findings&q=lib&sort=status&dir=desc` | 1118 | 8759 | 5386 | 4.8 |
| `/vulns?view=findings&q=lib&sort=seen` | 921 | 6757 | 4441 | 4.8 |
| `/vulns?view=findings&q=lib` | 870 | 6278 | 4005 | 4.6 |
| `/vulns?view=findings&sort=severity&q=lib` | 866 | 6557 | 3988 | 4.6 |
| `/vulns?q=lib&sort=hosts&dir=desc` | 806 | 6020 | 3654 | 4.5 |
| `/vulns?q=lib&sort=pkgs` | 812 | 5861 | 3564 | 4.4 |
| `/vulns?q=lib&sort=vendor&dir=desc` | 821 | 5834 | 3546 | 4.3 |
| `/vulns?q=lib` | 810 | 5795 | 3510 | 4.3 |
| `/packages?q=lib&kind=dpkg` | 989 | 5246 | 1841 | 1.9 |
| `/packages?q=li` |  | 5265 | 1531 |  |
| `/vulns?view=findings&sort=whynow&dir=desc&page=40` | 189 | 2988 | 1522 | 8.1 |
| `/vulns?view=findings&sort=whynow&dir=desc` | 101 | 2972 | 1511 | 15.0 |
| `/vulns?view=findings&sort=status&page=40` | 244 | 2682 | 1448 | 5.9 |
| `/packages?q=libpkg00` | 689 | 3750 | 1427 | 2.1 |
| `/vulns?view=findings&sort=status&dir=desc&page=40` | 263 | 2572 | 1426 | 5.4 |
| `/vulns?view=findings&sort=vex&page=40` | 145 | 3878 | 1388 | 9.6 |
| `/vulns?view=findings&sort=vex&dir=desc&page=40` | 146 | 3895 | 1381 | 9.5 |
| `/vulns?view=findings&sort=vex&dir=desc` | 117 | 3850 | 1361 | 11.6 |
| `/vulns?view=findings&sort=vex` | 119 | 3900 | 1359 | 11.4 |
| `/vulns?view=findings&sort=status` | 208 | 2531 | 1262 | 6.1 |
| `/vulns?view=findings&sort=status&dir=desc` | 229 | 2372 | 1251 | 5.5 |
| `/packages` | 762 | 1135 | 1140 | 1.5 |
| `/packages?page=100` |  | 1129 | 1116 |  |
| `/packages?page=1000` |  | 1138 | 1115 |  |
| `/packages?per=500&page=100` |  | 1120 | 1112 |  |
| `/vulns?view=findings&sort=fix` | 83 | 2753 | 1060 | 12.8 |
| `/vulns?view=findings&sort=fix&page=40` | 118 | 2734 | 1059 | 9.0 |
| `/vulns?view=findings&sort=fix&dir=desc&page=40` | 129 | 2351 | 1000 | 7.8 |
| `/vulns?subnet=10.1.0.0/16` | 267 | 1481 | 936 | 3.5 |
| `/packages?q=libxml2` |  | 1915 | 926 |  |
| `/packages?q=openssl` | 626 | 1926 | 924 | 1.5 |
| `/packages?q=libc6` |  | 1906 | 924 |  |
| `/vulns?q=src00&severity=HIGH` | 101 | 1896 | 827 | 8.2 |
| `/vulns?view=findings&sort=fix&dir=desc` | 91 | 2205 | 818 | 9.0 |
| `/vulns?view=findings&sort=whynow&page=40` | 103 | 1971 | 716 | 7.0 |
| `/vulns?view=findings&sort=whynow` | 72 | 1931 | 651 | 9.0 |
| `/hosts/host0001.example.org/vulns?source=container` |  | 464 | 466 |  |
| `/hosts/host0001.example.org/vulns` |  | 458 | 447 |  |
| `/hosts` | 67 | 277 | 435 | 6.5 |
| `/hosts?q=host01` | 68 | 278 | 405 | 6.0 |
| `/hosts/host0010.example.org/vulns` |  | 386 | 405 |  |
| `/hosts/host0001.example.org` |  | 318 | 322 |  |

All other pages (hosts and their tabs, a CVE page, containers, proposals, the other sorts without a search, plain `/vulns` and its filters) are at or below 0.45 s. Plain `/vulns` went from 1174 ms to 180 ms (median of 3; a p95 was not measured, so the 200 ms stretch target is met by the median only).

Old against new at 1.5M, selected paths (ms): plain `/vulns` 1174 to 180, `/vulns?priority=now` 1201 to 172, `sort=severity` 1786 to 181, a CVE page 176 to 153, `/packages` 1135 to 740, `/packages?q=li` 5265 to 1531, `/vulns?q=lib` 5795 to 3510, findings view with `sort=vex` 3900 to 1359, `sort=whynow&dir=desc` 2972 to 1511, `sort=fix` 2753 to 1060.

Still above the budget at 1.5M:
- Text searches of the findings and CVE view (`q=lib` matches every row): 3.5 to 5.7 s against 2.0 s. The cost is two reads of all matching rows (600k host groups, 800k image findings), about 1.7 us a row in the SQLite driver.
- The findings view with the keyed sorts `vex`, `status`, `whynow` and `fix`: 1.0 to 1.5 s against 1.0 s. Each key class scans `image_findings` once to list the urgency classes (0.4 to 0.65 s).
- `/packages` 0.74 s passes, `/packages?q=` 0.9 to 1.8 s passes.
- 200-host fixture: one path is above 1.0 s, `/vulns?view=findings&q=lib&sort=status&dir=desc` (1.1 s).

Growth: the ratios in the table are for 4.4 times the findings (319k to 1.4M) and 2.5 times the hosts. Search and the CVE pages grow 4.3 to 5.2 times (linear). Keyed findings sorts grow 5 to 15 times because the 200-host fixture has only 34k image findings and the 1.5M fleet has 827k (24 times): they scan the image table. `/hosts` grows 6 times for 2.5 times the hosts (the page lists all hosts with their rollup).

Write paths on the 1.5M fleet (ms, three runs each, same machine state; the old code is origin/main before this branch):

| Operation | Old | New |
|---|---|---|
| SaveScan of the big host (2438 findings) | 296 / 298 / 303 | 322 / 320 (736 on the first run after the migration, cold pages) |
| ReplaceSnapshot (500 hosts, 240k package rows) | 4387 / 4411 / 4458 | 4359 / 4397 / 4429 |
| SaveImageScan of the biggest image (15000 findings) | 56 / 58 / 59 | 58 / 58 / 67 |
| Back to back, last pass: SaveScan | 327 | 320 |

Start-up on the 1.5M fleet: the migrations 0074, 0080 and 0081 and the first build of `funnel_units` take 26 s. A full rebuild of the stale summary tables (`summary_state` set to stale) takes 56 s. The server does not serve pages while that runs: `store.Open` finishes before the listeners start.

Next structural steps (not built):
- Precomputed pages for the default view: a table of the first page of each scope, rewritten by the same write transactions. It would put plain `/vulns` below 100 ms.
- A summary table per search term class for text searches: store for each CVE the sorted package names and titles in an FTS table and read the CVE aggregates from `cve_agg` for the matching CVEs instead of reading every row.
- Stored urgency classes per digest and key class (fix, status, VEX) for the container side of the keyed sorts: they would replace the class scans of `image_findings`.
- For `/packages`: a stored open-CVE count and worst severity per package, kept by the same signed deltas as `cve_agg`.

## 14. Host pages and start-up at 1.5M (branch perf/hosts-startup)

Why: two items were open after section 13. `/hosts` and the host tabs were above 0.2 s at 1.5M findings. And the start-up of the program was said to take 56 s.

How it was measured: `TestPerfScalePaths` (host paths, `PW_PERF_ONLY=/hosts`, `PW_PERF_CPU`), `TestPerfHostPages` (the store calls of the host pages), `TestPerfStartup` (the steps of `cmd/patchsight` in order) and `TestPerfFeedWrite`, all on `pw-scalegen -scale 1500k`. Median of 3. The machine had a load average of 12 to 14 (other jobs, disk limited to 150 MB/s read), so every number is on the high side.

### Causes found

- `/hosts`: the profile showed 0.25 s in one query, `fillImageFindings`. It summed `digest_counts` (one row for each count group of every image) to get the image findings of each host. The same sum from `image_summary` (one row for each digest) is 100 times smaller. The test `TestPerfScalePaths` also did not do what the program does at start: it did not call `RefreshRollups` after `SetParkDays`, so every `/hosts` request computed the host summaries again. That explains about 0.1 s of the jump from 277 ms to 435 ms. The test calls it now.
- Host tabs: the finding rows of a host were built with the container repository computed four times for every image finding (`instr` and `substr` on a long text, 0.1 s for 40,000 rows). The summary read all rows twice (numbers, then sources). The tab badge counted all image rows one by one. The "now" count of a container loaded every network row into Go.
- Start-up: the funnel units are not rebuilt at a normal restart (the stamp `funnel=ok` was there already). What did cost: every KEV or EPSS write rebuilt all units, also when the act set had not changed. The EPSS write is done at every start by the feed jobs. A stale table (first start after the migration) was built before the first request. The first run of the history jobs (the daily snapshot) and the host summary refresh also ran before serving.

### Changes

| Change | Where | How it is verified |
|---|---|---|
| The image findings of `/hosts` come from `image_summary` joined with the scanned containers. | `host_image_findings.go` | `TestImageFindingsByHostEqualsDigestCounts` (the old query is the oracle) |
| The repository of each scanned container is computed once (`ct`, a materialized CTE). | `hostFindCTE` in `hostpages.go` | all host page tests, `TestHostPageQueryPlans` |
| The host summary reads the rows once, grouped by source. | `HostFindingSummaryScoped` | `TestHostTabFindingsEqualsOpenSummary` |
| The findings badge counts image findings from `image_summary` minus the assessed ones. | `HostTabsScoped` | `TestHostTabFindingsEqualsOpenSummary` |
| The "now" count of a container uses the stored `tier_rank`. Only VEX-lowered rows are looked at one by one. | `loadImageFindings` | `TestContainerNowCountEqualsPriorityRule` |
| Table `funnel_act` (migration 0090): the act set the units were built with. A KEV or EPSS write rewrites only the units of the hosts that have a group of a CVE that entered or left the set. It rebuilds all units when more than a third of the hosts are hit. An unchanged act set rewrites nothing. | `funnel_units.go`, `refreshSummaryFeeds` | `VerifyAggregates` compares the table, `TestRestartSkipsFunnelRebuild` |
| A stale table is built with the floor that `cve_agg` was written with, so the later `SetVEX` with the same floor does not build it again. | `ensureFunnelUnits` | `TestStaleFunnelBuiltOnceAtStart` |
| `OpenLazy` and `FinishStartup`: the program builds a stale table and runs `PRAGMA optimize` in the background after it listens. Until then the funnel is computed from the groups (the live computation that is also the test oracle). The host summary refresh and the first history run are in the background too. | `store.go`, `funnel_units_live.go`, `cmd/patchsight` | `TestLazyStartAnswersBeforeFinish`, `TestFunnelUnitsEqualLive` |

### Results (ms, median of 3, 1.5M findings, admin)

| path | before | after |
|---|---|---|
| `/hosts` | 333 | 33 |
| `/hosts?q=host01` | 373 | 32 |
| `/hosts/{big-container-host}/vulns` | 636 | 174 |
| `/hosts/{big-container-host}/vulns?source=container` | 711 | 164 |
| `/hosts/{mid-host}/vulns` | 573 | 151 |
| `/hosts/{big-container-host}` | 600 | 122 |
| `/hosts/{mid-host}` | 417 | 123 |

"Before" is the code of section 13 with the test fixed to call `RefreshRollups` (without it `/hosts` was 435 ms). All other host paths of the test are at or below 0.12 s. A p95 was not measured.

Start-up (steps before the listener starts, 1.5M findings, warm file cache):

| Case | Time |
|---|---|
| Restart, nothing changed: Open | 20 ms (first run 9 ms, then 3 ms) |
| Restart, nothing changed: until it can serve | 24 ms |
| First start after migration 0090, units valid: Open | 0.28 s |
| First start with stale units: Open | 0.4 s (the build, 1.1 s warm, runs in the background) |
| Audit chain check | 0.7 to 1.4 s (grows with the audit log) |
| Host summary refresh after a changed setting | 11 s, now in the background |
| First daily history snapshot of a day | 3 to 4 s, now in the background |

Feed writes (`TestPerfFeedWrite`): a KEV or EPSS write with the same data takes 0.24 s and rebuilds nothing (before: the same plus a full rebuild of the units, 1.1 s warm). When 60 CVEs cross the EPSS floor on this generated fleet the write takes 1.3 s and falls back to the full rebuild, because the generated CVEs sit on most hosts.

Not caused by the code: the first `Open` of a freshly copied database took 29 s to 2 min in the web test. The file was not in the page cache and the disk read limit was 150 MB/s. A running server has the file cached.

### What is not solved

- The 56 s of the report was not reproduced. The rebuild of the units is 1.1 s with a warm cache and 7 s on the first read of a cold file. A cold file under heavy disk load can be much slower.
- The host findings tab still reads every finding row of the host for the counts (about 40,000 image findings of a big container host: 90 ms of the 174 ms). A count table for the container part would remove it. That is not built.
- `RefreshRollups` after a changed setting takes 11 s at 500 hosts. It runs in the background now and the pages compute the summaries meanwhile (`/hosts` is slower during that time).
- `PRAGMA optimize` after a migration took 5 to 20 s on a cold file. It runs in the background.
- The audit chain check at start reads the whole audit log.

## 15. Search and keyed sorts at 1.5M findings (branch perf/vulns-search-fts)

Why: after section 13 the slowest `/vulns` pages at 1.5M findings were the text searches (3.5 to 5.7 s), the keyed sorts of the findings view (1.0 to 1.5 s) and the package searches (0.9 to 1.9 s). The target is 200 ms at the 95th percentile and the hard budget is 2 s.

How it was measured: `TestPerfScalePaths` on a database that `pw-scalegen -scale 1500k` built (500 hosts, 600,553 host findings, 827,474 image findings), as a global admin: one warm-up request, then the median of 3 (the test also prints the 95th percentile of its runs). "Before" is main at the start of this branch, "after" is the branch, both run on copies of the same database on the same machine in the same hour (load average 3 to 12, other jobs ran at the same time). The write paths come from `TestPerfScaleWrites` (internal/scalegen).

What the measurements showed:
- A search that matches most rows (`q=lib` matches every package) has to see every host finding group and every image finding. Through SQLite one read of the groups costs 0.55 to 0.9 s and one read of the image findings 0.8 s when the plan scans the table, and 1.9 s when the plan probes the search dictionary for every CVE. A `GROUP BY` in SQL is not cheaper (0.6 to 2.0 s). So the row transfer alone is about 1.5 s, and a page needs the rows several times. A different SQL text cannot reach the budget; the rows must not be read from the tables on each request.
- A full-text index on the finding rows does not help for this case: the word matches every row. (The search dictionary of section 11 already finds the CVEs of a selective word in a few milliseconds: `q=libc6` is 0.11 s before and after.)
- Each key class of a keyed sort scanned `image_findings` to list its urgency classes (0.4 to 0.8 s for each class). The list of statuses scanned both finding tables.
- `/packages` listed the packages with a grouped scan over all package rows and read the vulnerability map from all findings (0.7 s).

What was changed (all output stays the same):

| Change | Where | How it is verified |
|---|---|---|
| A broad search reads an in-memory copy of the findings. The copy has, for each host finding group and each image finding, small integers (CVE, host or digest, packed state) and the number of its text class (the CVE id, title, binary names and source name of a group; the CVE id, title and package of an image finding). The search text is matched against the text classes, not against rows. The copy is built by the first broad search after a commit (both tables at the same time, 2 to 3 s at 1.5M findings) and dropped when `PRAGMA data_version` of a connection of its own shows a commit of any other connection. It answers only the search text, the scope and the fix and parking conditions; every other filter (host, severity, vector, impact, subnet, one CVE) reads the tables as before. A search counts as broad when the dictionary has 2000 or more hits for it. The copy is a few tens of megabytes at 1.5M findings (estimated, see below). | `rowcols.go`, used by `groupScan`, `imageRows`, the compact-rows decision of `listCombinedPage` | `TestRowColsEqualTables` (CVE view, findings view and counts for 6 scopes and 360 filters, copy against tables), `TestListCombinedPageEqualsSortedSlowRowCols` (the sorted-page oracle with the copy forced on), `TestRowColsFollowCommits`, `VerifyAggregates` (family `row columns`) |
| The keyed sorts with a search read the rows of a key class from the same copy. | `rowcols.go` (`keyedClassRows`), `combined_keyclass.go` | the same oracle test |
| Key class cells: a table with the classes of each digest (urgency class, fix, status, VEX status) and one with the statuses of each host (migration 0082). The key classes of the sorts fix, status and vex list their urgency classes and statuses from them, not from a scan of the findings. The cells of a digest are rewritten next to `image_summary`, the statuses with the groups of a host. | `migrations/0082_key_class_cells.sql`, `rollup.go`, `finding_groups.go`, `combined_keyclass.go` | `VerifyAggregates` recomputes both tables; `TestListCombinedPageEqualsSortedSlow` (all sorts, 18 filters) |
| `/packages` with the sorts by vulnerability lists its packages from `package_stats` (the table the other sorts already use) when the host sets match, and keeps the vulnerability map of every package until a commit or an assessment expiry changes it. A page of a few names reads the vulnerability numbers by host and name (the index leads with the host). | `packages.go`, `package_stats.go` | `TestPackageVulnSortFromStatsEqualsScan`, `TestPackageVulnMapProbeEqualsScan`, `TestPackageVulnMapMemoFollowsCommits` |
| The counting loops of a page count in arrays instead of maps, look up the containers of a digest once for its run of rows, and the KEV and EPSS data of many CVEs is read in one statement. | `vulnlive.go`, `combined_page.go`, `combined_cont.go`, `exploit.go` | the oracle tests above |

Results at 1.5M (admin, ms, median of 3; the last column is the 95th percentile of 20 runs for the searches (`q=lib`) and the slowest of 3 for the other paths):

| path | before | after | p95 after |
|---|---|---|---|
| **Text search (the word matches every row)** | | | |
| `/vulns?q=lib` | 3563 | 672 | 673 |
| `/vulns?q=lib&sort=hosts&dir=desc` | 3679 | 706 | 645 |
| `/vulns?q=lib&sort=pkgs` | 3640 | 580 | 605 |
| `/vulns?q=lib&sort=vendor&dir=desc` | 3546 | 582 | 593 |
| `/vulns?view=findings&q=lib` | 4080 | 705 | 681 |
| `/vulns?view=findings&sort=severity&q=lib` | 4023 | 683 | 819 |
| `/vulns?view=findings&q=lib&sort=seen` | 4486 | 888 | 887 |
| `/vulns?view=findings&q=lib&sort=status&dir=desc` | 5472 | 577 | 611 |
| `/vulns?view=findings&q=lib&sort=vex` | 5783 | 527 | 553 |
| **Keyed sorts of the findings view** | | | |
| `/vulns?view=findings&sort=vex` | 1358 | 407 | 423 |
| `/vulns?view=findings&sort=vex&page=40` | 1402 | 435 | 442 |
| `/vulns?view=findings&sort=vex&dir=desc` | 1373 | 409 | 414 |
| `/vulns?view=findings&sort=vex&dir=desc&page=40` | 1404 | 414 | 440 |
| `/vulns?view=findings&sort=status` | 1262 | 396 | 396 |
| `/vulns?view=findings&sort=status&page=40` | 1433 | 556 | 559 |
| `/vulns?view=findings&sort=status&dir=desc` | 1218 | 341 | 360 |
| `/vulns?view=findings&sort=status&dir=desc&page=40` | 1457 | 548 | 576 |
| `/vulns?view=findings&sort=whynow` | 622 | 861 | 862 |
| `/vulns?view=findings&sort=whynow&page=40` | 706 | 744 | 922 |
| `/vulns?view=findings&sort=whynow&dir=desc` | 1438 | 432 | 445 |
| `/vulns?view=findings&sort=whynow&dir=desc&page=40` | 1478 | 395 | 403 |
| `/vulns?view=findings&sort=fix` | 1018 | 318 | 332 |
| `/vulns?view=findings&sort=fix&page=40` | 1037 | 297 | 320 |
| `/vulns?view=findings&sort=fix&dir=desc` | 811 | 344 | 351 |
| `/vulns?view=findings&sort=fix&dir=desc&page=40` | 977 | 501 | 512 |
| **Package overview** | | | |
| `/packages` | 1137 | 74 | 75 |
| `/packages?page=100` | 1149 | 72 | 76 |
| `/packages?page=1000` | 1147 | 71 | 74 |
| `/packages?per=500&page=100` | 1183 | 73 | 77 |
| `/packages?q=li` | 1496 | 369 | 371 |
| `/packages?q=lib&kind=dpkg` | 1871 | 967 | 765 |
| `/packages?q=libpkg00` | 1486 | 605 | 480 |
| `/packages?q=libc6` | 955 | 65 | 70 |
| `/packages?q=libxml2` | 943 | 70 | 75 |
| `/packages?q=openssl` | 940 | 98 | 100 |
| **Selective searches (unchanged: the dictionary finds the CVEs)** | | | |
| `/vulns?q=libc6` | 114 | 95 | 102 |
| `/vulns?q=libxml2` | 121 | 101 | 106 |
| `/vulns?view=findings&q=libc6` | 150 | 105 | 110 |


Paths this pass does not aim at: 140 other paths of `TestPerfScalePaths` (the CVE view and its sorts, the findings view without a search, `/hosts`, the host pages, `/cves`, `/containers`, ...) were run old, new, old, new in one hold of the lock, in two or four runs of each code. Taking the best run of each, no path is more than 10% and 40 ms slower, and the median ratio new to old is 0.98. A single run of one path varies by 10 to 30% on this shared machine (the CVE view sort `/vulns?sort=id` took 193 to 279 ms in different runs of the same code), so a single run of a 200 ms path says little about a change of 10%.

After the merge with main and section 14 (host pages and start-up), the `/vulns` and `/packages` paths (136 paths) were run again against that code on a fresh copy of the same database, old, new, new, old: no path is more than 10% and 40 ms slower (best of two runs), and the median ratio is 0.98. The searches and keyed sorts of the table keep their gains (for example `q=lib` 3494 to 476 ms, `sort=vex` 1367 to 348 ms, `/packages` 1120 to 70 ms).

Write paths on the 1.5M fleet (`TestPerfScaleWrites`, median of 3 on copies of the same database, ms):

| Operation | Old | New |
|---|---|---|
| SaveScan of the big host (2438 findings), unchanged | 6854 (first run, cold) / 353 / 312 | 391 / 545 / 310 |
| SaveScan of the big host, 10% of the findings changed | 6795 / 3634 / 2586 | 2773 / 2485 / 2569 |
| SaveScan of the big host, changed back | 3393 / 2593 / 2969 | 2538 / 2491 / 2818 |
| SaveImageScan of the biggest image (15,000 findings), unchanged | 73 / 73 / 77 | 65 / 70 / 69 |
| SaveImageScan of the biggest image, 10% changed | 11190 / 9255 / 9548 | 7594 / 7730 / 7442 |
| SaveImageScan of the biggest image, changed back | 8132 / 8486 / 7610 | 7449 / 7335 / 7830 |
| ReplaceSnapshot (500 hosts) | 6552 / 5345 / 4818 | 4676 / 4681 / 4562 |

The old code ran first on its copy of the database, so its first run pays for cold pages. The new code writes one more group-by of the host (statuses) for a host write and one more group-by of the digest (cells) for an image write. Both are inside the noise of the runs: the best unchanged SaveScan is 310 ms in both, the unchanged SaveImageScan 65 ms against 73 ms.

Start-up: migration 0082 builds the two tables from the rows. It adds no measurable time: `store.Open` took 10.8, 12.6 and 12.5 s on three copies of the database with the migration, and 12.2 s with the old code and no migration (most of it is the start-up rebuild of section 13).

Behaviour of the copy, in short sentences:
- Safety: a build or a read of the copy that fails is no error of the request. The request reads the tables, so the answer is never empty or partial (`TestRowColsFailureFallsBackToTables` forces both failures). A copy is stored only after a complete build.
- The lazy start (`OpenLazy`, `FinishStartup`, background rollups) writes only derived tables. Every such commit changes `PRAGMA data_version`, so a copy built before it is dropped and built again (`TestRowColsDroppedByAnyCommit`). The tables the copy is made of are final before the server listens, because the migrations run in `Open`.
- The first broad search after a commit builds it. At 1.5M findings that takes 2 to 3 s, about as long as one search took before. The next searches use it until the next commit.
- Any commit of the database drops it, also a commit of another table. A fleet that writes every few seconds gets little from it: a search that has to build the copy costs about as much as a search cost before this pass.
- It is shared by the writer handle and the read pool of the same file, and it is not used for a read inside a write transaction.
- No copy is kept above 6 million rows (groups plus image findings). The search then reads the tables.
- `VerifyAggregates` compares a current copy with the tables.

Still above the budget at 1.5M (see also the table):
- `/vulns?subnet=...` (0.9 to 1.2 s) and a search together with a host, severity, vector, impact or CVE filter (`q=src00&severity=HIGH` 0.9 s): the copy does not know these filters, so they read the tables as before. They were not part of this pass.
- The first search after a commit builds the copy: 2.3 to 2.4 s for the build alone (parallel read of both tables, three builds), and 2.0 to 2.1 s for the whole first `/vulns?q=lib` request (three fresh processes, 2004, 2096, 2108 ms; the later requests take 0.5 s). That is above 1.5 s. A fleet that commits all the time pays this on most searches. A build in the background after a commit (a goroutine that waits for a quiet moment) would not help the first request: while it runs the request must read the tables (3.5 s) or wait, because a stale copy is never used. What would help is a smaller build: keep the rows per host and replace only the rows of the host that a scan wrote.
- The stretch target of 0.3 s is met by the sorts fix, status, vex and why now without a search (0.3 to 0.5 s, why now ascending is 0.6 to 0.9 s) and by `/packages` without a filter. It is not met by the searches that match every row (0.5 to 0.9 s): the time is in the page itself (the counts, the CVE aggregates, the feed lookups of 20,000 CVEs), not in the read of the rows.
- The 95th percentile was measured with 20 runs for the `q=lib` searches only. The other numbers are the median of 3 (the table gives the slowest of 3).
- The 200-host fixture and tenant-restricted scopes at 1.5M were not measured again. The oracle tests cover tenant scopes on the small world.
- The copy needs 49 MiB of live Go heap at 1.5M findings (600,553 groups, 827,474 image findings, 73,454 text classes; `runtime.ReadMemStats` after a garbage collection, `TestPerfRowColsBuild`) for as long as it is current.

Next steps (not built):
- Keep the copy per host and replace only the rows of the host that a scan wrote, so that a commit does not drop all of it. (Done in section 16.)
- A stored per-package open-CVE count (with the assessments and the system-container hosts taken out at read time) would remove the 0.7 s read of the vulnerability map after a commit.
- The CVE aggregates of a search could come from `cve_agg` for the CVEs whose rows all match.

## 16. The rest of the slow pages at 1.5M findings (branch perf/vulns-slow-rest)

Why: after section 15 these pages were still above the budget at 1.5M findings: `/vulns?subnet=...` (0.9 s), a search with a filter (`q=src00&severity=HIGH`, 0.9 s), the findings view with `q=lib&sort=seen` (0.9 s), `/packages?q=lib&kind=dpkg` (0.76 s) and the ascending why-now sort (0.67 to 0.75 s). The first broad search after any write took 2.9 s, because every commit dropped the in-memory copy of section 15 and the next search built it again from nothing. The target is 200 ms at the 95th percentile.

How it was measured: the same as in section 15. `TestPerfScalePaths` on a copy of the database that `pw-scalegen -scale 1500k` built, as a global admin, with one warm-up request and then the median of 7 runs (the table also gives the slowest run). "Before" is main at the start of the branch, "after" is the branch. Both ran back to back on copies of the same file, three times each (the table shows the best median of the three for each code; the machine was shared, one run varies by 10 to 30%). The first search after a write comes from `TestPerfScaleFirstSearchAfterWrite` (internal/scalegen). The write paths come from `TestPerfScaleWrites`.

What was changed (all answers stay the same):

| Change | Where | How it is verified |
|---|---|---|
| The copy is brought up to date, not built again. Triggers (migration 0120) count every write of each host (table `finding_groups`) and each image digest (table `image_findings`) in `rowcols_dirty`. When `PRAGMA data_version` shows a commit, the next read compares the numbers with the ones the copy saw, reads again only the changed hosts and digests, and keeps all other rows. A scan writes one host, so it costs one host. A commit of other tables keeps all rows. A change of more than a quarter of the rows (a feed write that changes the tier of many hosts) builds the copy from nothing, as before. | `rowcols.go` (`patchRowCols`), `migrations/0120_rowcols_dirty.sql` | `TestRowColsRefreshByMarks` (a scan of one host, of a new host, of one image, of a host without findings, a commit of other tables: no build from nothing, the copy equals the tables after each step), `TestRowColsRefreshFallbacks`, `VerifyAggregates` |
| The copy also answers a host set (the subnet filter), severity, vector, impact and the remote filter, with or without a search text. Each row has a profile number (its severity, vector and impact text). The filters are tested once for each profile, not for each row. | `rowcols.go` (`colsSel`) | `TestRowColsWideShapesEqualTables` (432 filters, two scopes, CVE view and findings view), `TestRowColsEqualTables` |
| The package page reads the number of open groups for its package names from the copy (a new column with the package of each group). | `packages_hint.go`, `rowcols.go` | `TestOpenGroupsByPackageCopyEqualsTables` |
| The why-now sort reads its batch classes of the container side from the copy. Each CVE of a batch has its key (KEV, EPSS and the remote bit) from the batch list. The rows are sorted by that key and read class by class. | `combined_keyclass.go`, `rowcols.go` (`keyedBatchRows`) | `TestListCombinedPageEqualsSortedSlowRowCols` (all sorts, with the copy forced on) |
| The container counts of a search add up the image rows by digest and state once for the request, then loop over the containers. Before, they looped over every image row and every container of its digest (the first-seen sort asked for them many times). | `combined_cont.go` | the same oracle tests |
| The KEV and EPSS values of the CVEs of a page are kept in memory until a write of the tables `kev` or `epss` (the same triggers count them, kinds `k` and `e`). A page of 20,000 CVEs read them from SQL each time. | `feedmemo.go` | `TestFeedMemoFollowsFeedWrites` (insert, update and delete through plain SQL) |
| The program builds the copy in the background when it has started (`WarmRowCols`), so the first search finds it ready. | `cmd/patchsight/main.go` | `go build` only; the effect is measured by the first search of a process |

Results at 1.5M (admin, ms, median of 7 and slowest of 7; before and after as described above):

| path | before median | before slowest | after median | after slowest |
|---|---|---|---|---|
| `/vulns?subnet=10.1.0.0/16` | 933 | 957 | 357 | 364 |
| `/vulns?q=src00&severity=HIGH` | 869 | 903 | 141 | 144 |
| `/vulns?view=findings&q=lib&sort=seen` | 880 | 903 | 382 | 409 |
| `/packages?q=lib&kind=dpkg` | 757 | 778 | 128 | 131 |
| `/vulns?view=findings&sort=whynow` | 669 | 689 | 255 | 260 |
| `/vulns?view=findings&sort=whynow&page=40` | 754 | 776 | 283 | 289 |
| `/vulns?view=findings&sort=whynow&dir=desc` | 299 | 310 | 295 | 312 |
| `/vulns?view=findings&sort=whynow&dir=desc&page=40` | 347 | 349 | 345 | 352 |

First broad search after a write (`/vulns?q=lib`, store call, ms; "then" is the next two searches):

| | before | after |
|---|---|---|
| very first search of a process (builds the copy) | 2926 | 3447 to 3584 |
| first search after a scan of the biggest host (10% of its findings changed) | 2915, 2948, 2953 | 396, 402, 405 |
| first search after a scan of the biggest image | 2892, 2938, 2964 | 444, 453, 471 |
| the next searches | 471 to 549 | 349 to 398 |

The very first search of a process is slower by 0.6 s, because the copy has more columns and keeps its lookup maps. The program now builds the copy in the background at start, so no request pays for it. (`WarmRowCols` was not run in a real server for this table.)

Write paths on the same database (`TestPerfScaleWrites`, median of 3, ms; two runs of each code):

| Operation | Before (two runs) | After (two runs) |
|---|---|---|
| SaveScan of the big host, unchanged | 603 / 594 | 628 / 706 |
| SaveScan of the big host, 10% changed | 2896 / 2878 | 2888 / 2845 |
| SaveScan of the big host, changed back | 2728 / 2742 | 2847 / 2759 |
| SaveImageScan of the biggest image, unchanged | 64 / 61 | 60 / 58 |
| SaveImageScan of the biggest image, 10% changed | 8729 / 8880 | 8781 / 9435 |
| SaveImageScan of the biggest image, changed back | 8632 / 8642 | 8796 / 8704 |

A trigger adds one small update for each written row. A scan of the big host rewrites all its group rows even when nothing changed, so the unchanged case shows it most: 594 and 603 ms before, 628 and 706 ms after (+4% to +19%, inside the spread of one run on this machine, not proven). The cases that change findings are within 1% to 8%, and one image run of 9.4 s is the slowest of all.

Memory: the live Go heap with the copy is 62 to 65 MiB at 1.5M findings (600,553 groups, 827,474 image findings, 73,454 text classes; `TestPerfRowColsBuild` and the first-search test), against 49 MiB in section 15. The extra 13 to 16 MiB are the profile, package and text columns and the lookup maps that a refresh needs. A refresh of one host allocates the group columns again (about 15 MiB, short-lived), a refresh of one digest the image columns (about 33 MiB, short-lived). The memory of the feed values is not measured: it holds one small entry for each CVE that a page asked for (about 70,000 CVEs at this size, estimated at 5 MiB).

All paths of `/vulns`, `/packages` and `/hosts` (157 paths of `TestPerfScalePaths`) were run before and after: run branch, main, branch, main in one hold of the lock, with the best of two medians for each code, no path is more than 10% and 30 ms slower, and the median ratio of new to old is 0.99. The number of paths above 200 ms went from 55 to 51. The searches that match every row and the sorts of the findings view got faster too (for example `/vulns?q=lib` 495 to 392 ms, `/vulns?view=findings&q=lib` 664 to 361 ms, `/vulns?view=findings&q=lib&sort=vex` 531 to 418 ms), because of the container counts and the feed memory.

Behaviour of the copy, in short sentences:
- Safety: a failed build, a failed refresh and a failed read of the copy are no error of the request. The request reads the tables, so the answer is never empty or partial (`TestRowColsFailureFallsBackToTables`, `TestRowColsRefreshFallbacks`). A failed refresh drops the copy.
- The marks come from triggers, so any writer is covered: the scan paths, the feed refresh, the migrations and plain SQL. The triggers for updates name the columns the copy is made of; a change of `vrank` or `last_seen` is no mark.
- A refresh needs the table `rowcols_dirty`. When it cannot be read, the copy is built from nothing, as in section 15.
- A search without any filter still reads the stored counts. A read of key classes without a filter uses the copy only when it exists or can be refreshed; it never builds it.
- The dictionaries of the copy (CVE ids, text classes, packages) only grow while the copy is refreshed. When refreshes added more than half of what a build holds, the next change builds the copy from nothing.
- `VerifyAggregates` compares the copy with the tables for each host and each digest, in any row order.

Still above the budget at 1.5M findings:
- `/vulns?subnet=...` (0.36 s) and the findings view with `q=lib&sort=seen` (0.38 s): the copy removed the read of the rows, but the page still runs many small reads of the stored count tables (act-now hosts, the funnel, the host side: 50 to 120 ms each).
- The why-now sort is 0.26 to 0.30 s ascending. The descending order (0.30 and 0.35 s) starts with the classes of CVEs that are on no feed; those are still read through SQL and the key class cells, as in section 15.
- A search that matches every row (`q=lib`) is 0.36 to 0.52 s. 51 of the 157 paths of `/vulns`, `/packages` and `/hosts` are still above 200 ms, mostly the sorts of the findings view and of the CVE view (0.2 to 0.5 s).
- The copy is built from nothing after a change of many rows. A write of the KEV or EPSS data that changes the tier of findings on many hosts does that. A build takes 3.1 s (2.3 s in section 15); it runs while the request waits unless the program built it at start. The pages that need it meanwhile read the tables.
- `ReplaceSnapshot` (all hosts) was not run against the first search: its database file has no snapshot file. If it rewrites the group rows of all hosts, the next search builds the copy from nothing.
- The 95th percentile is the slowest of 7 runs here, not 20 runs. The 200-host fixture and tenant-restricted scopes at 1.5M were not measured again; the oracle tests cover tenant scopes on the small world.

## Open items

- History fleet pages at 1.5M: the effect of the `dhc_actnow` index and the weekly rollup is not measured at 1.5M. The package table of the weekly page needs a new measurement on a quiet machine.
- The search dictionary (section 11) has no automatic compaction policy.

## For developers

- Do not run heavy scale runs in the backup and update window (03:20 to 04:45 Europe/Berlin). Run one generator at a time. Use `flock` on a shared lock file (like `scalegen.lock`) so that two runs do not start together.
- Before you time reads on a fresh database, wait until I/O pressure is low (`some avg10` of 2 or less). Disk load from other jobs makes the wall times wrong.
- Delete the generated database, its WAL, SHM, metadata and snapshot files when you are done.
- Run `make check` before you commit. If the default staticcheck cache is read-only on your machine, set `TMPDIR` and `STATICCHECK_CACHE` to a writable directory.
