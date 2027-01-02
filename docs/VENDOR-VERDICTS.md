# Vendor verdicts

This page explains the "Vendor says" column on the `/vulns` page of PatchSight. It shows what the maker of your
operating system says about a [CVE](GLOSSARY.md#cve) (a public number for one known security hole). Read it
if you want to turn this feature on, or if you want to know where the text in the column comes from.

## What this feature does

Admins see many "critical, no fix" CVEs. [Trivy](GLOSSARY.md#trivy) is the scanner that PatchSight uses. It gives each
finding a vendor status such as `affected`, `will_not_fix` or `fix_deferred`. It does not give the reason of the vendor.

The "vendor verdict" feature adds that reason. A "vendor" here is the maker of a Linux [distribution](GLOSSARY.md#distribution)
(for example Debian, Ubuntu or Red Hat). The feature stores what the distribution says about one CVE in one package of one
release. It shows this as one column, **Vendor says**, on `/vulns`. The column looks the same for every distribution.

Example of what you see: `Debian: will not fix` and the vendor state in brackets, `(open, ignored)`.

A verdict is **display data only**. It does not hide, park, count again or rank a finding differently. The status
API, the [Zabbix](GLOSSARY.md#zabbix) totals and the finding counts stay the same. Why: if a verdict changed the counts,
a number in Zabbix could drop because of text from outside, and nobody would see why.
The lookup `Store.VerdictsOf(ctx, findings)` is the code that gives the verdict to the pages.

## Before you start: what works today

| Distribution | Status |
| --- | --- |
| Debian | Works. |
| Ubuntu | Works. |
| Red Hat family (RHEL, CentOS, Rocky Linux, AlmaLinux, Oracle Linux) | Works. PatchSight scans these hosts with Trivy and uses the Red Hat verdicts for all of them. |
| Fedora | No verdict. PatchSight scans Fedora hosts, but it has no verdict source for them. |
| SUSE (SLES, openSUSE Leap) and Arch Linux | No verdict source. |
| Alpine | No source. The Alpine security data has no "will not fix" reasons, so there is nothing to show. |
| Third-party packages | No verdict. A distribution verdict is about the package of the distribution. |
| Container findings | No verdict. Containers have no host operating system. |

## How a finding gets a verdict

Why: the same CVE can have a different verdict in each release of a distribution. So PatchSight must pick the right release.

1. PatchSight reads the operating system name and version of the host.
2. PatchSight converts the version into a release name, as the table shows. The code uses this conversion.

   | Host OS | Host version | Release used |
   | --- | --- | --- |
   | `debian` | the major version, for example `12` | the codename, for example `bookworm` (known: 9 stretch, 10 buster, 11 bullseye, 12 bookworm, 13 trixie, 14 forky) |
   | `ubuntu` | the version as YY.MM, for example `24.04` | the codename, for example `noble` |
   | `redhat`, `centos`, `rocky`, `alma`, `oracle` (also `rhel` and `almalinux`) | the major version, for example `9` | the major version itself (one or two digits) |

3. PatchSight looks for a stored verdict with the same source, release and CVE.
4. It matches the package by source package name first. If there is none, it matches by package name.

## Data model

The verdicts live in the table `vendor_verdicts` (created by migration 0036). A row is unique for the four values
source, release, CVE and package (the primary key).

| Field | Meaning |
| --- | --- |
| `source` | `debian`, `redhat` or `ubuntu` |
| `release` | The release codename of Debian or Ubuntu (for example `bookworm`). For Red Hat family: the major version. |
| `verdict` | The normal form of the verdict: `will_not_fix`, `deferred`, `minor`, `affected`, `not_affected`. The value `unknown` is never stored. |
| `raw_state` | The state in the words of the vendor, cleaned. Examples: `open, ignored`, `Will not fix`. |
| `note` | The short reason of the vendor, cleaned. At most 300 characters. |
| `url` | The page of the vendor tracker for this CVE. PatchSight builds it from the checked CVE id. |

## Trust rules

Why: all text from a feed comes from outside. An attacker could put harmful text in it. So PatchSight treats it as untrusted.

- PatchSight checks CVE ids, package names and release names.
- PatchSight removes control characters (hidden non-text characters) from notes, joins each note into one line and cuts it to the length limit.
- The web pages escape this text. Escaping means a page shows the text as text and never runs it.
- PatchSight drops one bad or broken entry. For Debian, an entry with an unexpected value type is skipped and counted in the log.
- PatchSight rejects a whole download if it has a syntax error or if the body is too large. Then it keeps the last good data. You do not need to act. Look in the log for the reason if it happens often.

## Turn a source on

Why: every source is **off by default** in the code. The shipped deploy config (`deploy/patchsight.toml.template`) sets all three URLs. An empty URL means: no request for that source, and the stored data of that source is removed.

**Warning:** if you clear a URL after the source was on, PatchSight **deletes the stored data of that source**.

1. Open the PatchSight config file. In a standard install this is `/opt/patchsight/config.toml` on the Docker host.
2. Add or change the `[vendor]` section. Here is an example with the official URLs, as far as they were known when this page was written:

   ```toml
   [vendor]
   debian_url = "https://security-tracker.debian.org/tracker/data/json"
   debian_releases = []            # extra release names to keep; the releases of the Debian hosts are always kept
   redhat_url = "https://access.redhat.com/hydra/rest/securitydata/cve/"
   redhat_per_minute = 20          # 1..120
   ubuntu_url = "https://ubuntu.com/security/cves/"
   ubuntu_per_minute = 20          # 1..120
   refresh = "24h"                 # 1h..168h
   # allow_http = false            # lab only
   ```

3. Keep only the sources you need. Remove a line, or set the URL to `""`, to leave a source off.
4. Check each URL before you turn it on. Open it in a browser, or run `curl -I <URL>` on the Docker host. A good URL answers with a page and no error.
5. Restart PatchSight.
6. Open `/vulns` and look for the **Vendor says** column. Data appears after the first download, so wait for it. The first Debian download can take some time.

Rules for the URLs:

- A URL must be https and must have no user name or password in it.
- Plain http works only with `allow_http` (lab only). Redirects must stay on https. There can be at most 3 redirects.
- No test in the PatchSight code uses the network. So only you can check that the URLs work.

To turn a source off later, set its URL to `""` and restart PatchSight. Remember the warning above about the stored data.

## Network connections (egress)

Why: [egress](GLOSSARY.md#egress-allowlist) means traffic that leaves your network. Your firewall must allow these hosts, or the feed fails.

| Source | Host to allow | Port |
| --- | --- | --- |
| Debian | `security-tracker.debian.org` | 443 |
| Red Hat | `access.redhat.com` | 443 |
| Ubuntu | `ubuntu.com` | 443 |

You only need the hosts of sources that are switched on. To check a host, run `curl -I https://<host>/` on the Docker host.
The full list of every outbound connection of PatchSight is in [RUNBOOK.md](RUNBOOK.md), section 2.

## How each source works

### Debian

PatchSight downloads one file, the Debian tracker JSON. It holds, for each package and CVE, the state per release.

- Size limit: at most 256 MiB compressed and at most 256 MiB decompressed. A MiB is 1,048,576 bytes. PatchSight detects gzip by its first bytes (magic bytes) and reads the data as a stream.
- PatchSight keeps only the releases that your hosts run, plus the releases in `debian_releases`.
- PatchSight keeps only entries that say something useful:

  | Debian entry | Stored verdict |
  | --- | --- |
  | `open` with the marker ignored or end-of-life | `will_not_fix` |
  | `open` with the marker postponed | `deferred` |
  | `open` with the marker no-dsa and "minor" | `minor` |
  | `open` with any other no-dsa marker | `deferred` |
  | urgency `unimportant` | `minor` |
  | `resolved` with fixed version `0` | `not_affected` |

- PatchSight does not store plain open entries, undetermined entries or resolved fixes. Trivy already shows those.
- No download happens while there is no Debian host and no release in `debian_releases`.
- A new release on a host starts a refresh at once.

### Red Hat family

PatchSight asks one query per CVE: `<redhat_url>/<CVE>.json`. It asks only for CVEs that currently have a finding on a host of the Red Hat
family (see the table in "How a finding gets a verdict"). Fedora is not part of this list. It never downloads everything.

| Red Hat `package_state[].fix_state` | Stored verdict |
| --- | --- |
| `Will not fix`, `Out of support scope` | `will_not_fix` |
| `Fix deferred` | `deferred` |
| `Affected` | `affected` (`minor` when `threat_severity` is Low) |
| `Not affected` | `not_affected` |

- The note is the statement of Red Hat, or its severity.
- A module package has one entry for each module stream, for example `nodejs:18/nodejs`. PatchSight does not know the stream of a host. It stores the most urgent state and names the module in the raw state. It stores `not_affected` only when no entry of the package is about a module stream and no entry says something else.
- PatchSight uses only the entries for RHEL products. The clones (CentOS, Rocky Linux, AlmaLinux, Oracle Linux) get the RHEL verdict of the same major version.
- Red Hat states that are not in this table (for example `New` or `Under investigation`) are not stored.

### Ubuntu

PatchSight asks one query per CVE: `<ubuntu_url>/<CVE>.json`. It asks only for CVEs with a finding on an Ubuntu host. It reads the state per release codename:

| Ubuntu state | Stored verdict |
| --- | --- |
| `ignored` | `will_not_fix` |
| `deferred` | `deferred` |
| `needed` or `pending` | `minor` when the priority is negligible or low, else `affected` |
| `not-affected` | `not_affected` |
| `DNE` (the release has no such package) | Not stored. A host that has the package got it from another source. |
| `released` alone | Not stored. It is a normal fix. |

A fix can exist only in an ESM stream (ESM is Ubuntu's paid extra support, part of Ubuntu Pro). Examples are `esm-infra/...`, `esm-apps/...`, or `released` with "esm" in its description while the plain release is not fixed. In that case PatchSight keeps the verdict of the plain release and adds the note "fix only via Ubuntu Pro/ESM".

## Sorting by the vendor verdict

The headers "Vendor says" (CVE list) and "Vendor and VEX" (findings list) of `/vulns` sort by a rank. The first click sorts the most urgent first:

| Rank | Vendor verdict | Maintainer VEX status |
| --- | --- | --- |
| 0 | affected | affected |
| 1 | will not fix | |
| 2 | fix deferred | under investigation |
| 3 | minor issue | |
| 4 | no verdict, or the verdict "unknown" | no VEX statement |
| 5 | not affected | not affected or fixed |

- A host finding has the rank of its own verdict. A container finding has the rank of its maintainer VEX status.
- A CVE has the lowest rank of its findings in the scope of the viewer. The other filters of the page do not change it, and neither do parking or assessments.
- The header "Packages" sorts by the first package name (A to Z), then by the number of packages. The package names are the same for all findings of the CVE in the scope: the source package of a host finding and the package of a container finding.
- These values are stored (`finding_groups.vrank` and the table `cve_sort`). The program writes them in the transaction that changes the findings, the OS of a host, the vendor feed or the VEX status of an image finding. `VerifyAggregates` recomputes them and reports a difference.

## For developers

The text below holds details that admins do not need.

- Rate limits of the per-CVE sources (Red Hat and Ubuntu): at most `*_per_minute` queries per minute. PatchSight spaces them evenly. The rest waits for the next round.
- Each CVE is asked again only after `refresh`. A failed CVE is due again after at most one hour.
- PatchSight asks CVEs that it never asked first. Then it asks the CVE with the oldest last try.
- One query fails after 90 s without data, or after 3 min in total. If the connection was open, PatchSight skips only this CVE. The round continues.
- Only the service's own answer for an unknown CVE is cached as "nothing to say". It is a 404 with this body: Ubuntu `{"message":"CVE with id 'CVE-…' does not exist"}`, Red Hat the JSON string `"{\"message\":\"Not Found\"}"`. Any other 404 is a failed query, and the stored data stays. An answer that does not name the CVE is a failed query too. An HTTP 429 or 5xx answer ends the round. A connection error (DNS, dial, TLS) ends it too.
- After a failed round, the source waits 5 minutes before the next round. The wait doubles after each failed round, up to one hour. A good round ends the wait.
- One answer is capped at 4 MiB for Red Hat and 8 MiB for Ubuntu.
- PatchSight removes the data of CVEs that no longer have a finding.
- The table `vendor_cve_cache` holds the query times. The table `vendor_feeds` holds the state of each source. It is separate from `exploit_feeds`, so the exploit feed state and the status output do not change.
- The Debian write is one short transaction, about 0.1 s for 30,000 verdicts.
