# Third-party packages matched to NVD

## Why

The vulnerability scan matches operating system packages only with the data of your distribution.
A package from a vendor repository (for example Docker or PostgreSQL PGDG) gets no CVEs from it.
This feature matches such packages with the NVD (National Vulnerability Database) by CPE.
A CPE is the NVD name of a product.

## Switch it on

Set `[inventory] third_party_match = true` and `[nvd] url`. The default is off.
When you set the switch to off again, PatchSight removes the rows and the findings at startup.

## What happens

1. The known repository list (`internal/knownrepo/known_repos.toml`) says which packages are which product.
2. PatchSight reads the upstream version from the package version. Example: `5:28.1.1-1~debian.12~bookworm` is `28.1.1`.
3. The feed loop fetches the NVD data of each product and compares the versions.
4. The findings have the ecosystem `nvd-cpe`. Their title starts with "NVD by CPE (known source NAME)".
   KEV and EPSS apply to them, as to other findings.

## When a package is covered

A package is covered only when all of these are true:

- PatchSight read an upstream version.
- The NVD data of each mapped product was fetched in the last 48 hours.
- The matcher saved its result for this package, repository and feed data. A new mapping or feed refresh waits for a successful pass, even if that pass finds no CVEs.
- The mapping is complete (not `partial`).
- The package list and the origin list of the host are not older than 24 hours and not cut.

In all other cases the package is "not covered". No finding is then no proof.
A package without a mapping is also not covered.
The Software tab of a host shows the reason and the date of the data.

## Mapped packages

| Repository | Packages | NVD products |
|---|---|---|
| Docker | `docker-ce` | `mobyproject:moby`, `docker:engine`, `docker:docker` |
| Docker | `containerd.io` (partial: it also ships runc) | `linuxfoundation:containerd` |
| Grafana | `grafana`, `grafana-enterprise`, `grafana-oss` | `grafana:grafana` |
| PostgreSQL (PGDG) | server, client, contrib and PL packages, `libpq5`, `libpq-dev` | `postgresql:postgresql` |
| PostgreSQL (PGDG) | `pgbouncer` | `pgbouncer:pgbouncer` |
| Zabbix | server, proxy, agent, frontend, web service, Java gateway | `zabbix:zabbix` |
| Zabbix | `zabbix-agent2` | `zabbix:zabbix`, `zabbix:zabbix-agent2` |

`docker-ce-cli`, Loki, Promtail and Alloy have no mapping: the NVD data for them is too thin.
They stay "not covered".

Add a mapping with `[[source.cpe]]` in the `[known_repos] file`. An entry of the file replaces the whole built-in
entry with the same `id`. Use only product names that are in the NVD CPE dictionary.
A name that does not exist gives no CVEs, and the package then looks clean.

## Limits

- If a page is missing required fields or the pages do not agree with the result count, PatchSight keeps the previous cache and the time of the last success.
- The NVD data can be late or incomplete. Check the advisories of the vendor too.
- A version range that PatchSight cannot compare gives a finding with the status `under_investigation`.
- A version with a `+security` suffix (Grafana) cannot be compared with NVD versions. The findings of the release
  have the status `under_investigation`, and the package is never "covered".
- A fixed version is the upstream release, not the package version. It is never a version that another affected
  range of the CVE holds (over all mapped products). If no such version is known, the finding has no fixed version.
- The patch history counts a finding as fixed when the package left the affected version, also when the scan saw
  that change before the match ran.
- A fix is an update from the vendor repository. PatchSight makes no update proposal for these findings.
  It shows them as manual fixes: "update from the vendor repo".
- The distribution data can also report a CVE for the same package. PatchSight then shows the NVD finding only when
  NVD has a fix and the distribution data has none. PatchSight keeps the NVD match that it leaves out. When the
  vulnerability scan stops reporting the CVE, the NVD finding is back at once.
