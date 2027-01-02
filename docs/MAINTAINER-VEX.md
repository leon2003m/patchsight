# Maintainer VEX

This page explains how PatchSight uses statements that the maker of a container image publishes about its own image.
Read it before you turn the feature on. It is for admins who scan container images and want fewer
unimportant alerts.

**Read this first.** The feature is off by default. The Trivy release that the Dockerfile pins (0.76.2) was **not run**
with this feature during development, because the test environment had no Trivy binary and no network.
Check one real scan before you turn the feature on (see "Check one real scan").

## What this feature does

A [maintainer](GLOSSARY.md#maintainer) is the person or team that makes and updates a software package.
A maintainer can publish a [VEX](GLOSSARY.md#vex) statement. A VEX statement says
"CVE-X is not affected in this image". A [CVE](GLOSSARY.md#cve) is a public number for one known security hole.

PatchSight trusts these statements and lowers the priority of the finding. This saves you work. If PatchSight asked an
admin to confirm each image, the admins would get too many questions and would stop reading them (admin exhaustion).
So no admin click is needed.

How the work is shared:

- [Trivy](GLOSSARY.md#trivy) is the scanner that PatchSight starts. Trivy reads the VEX statements (`--vex`).
- Trivy hides the matching [findings](GLOSSARY.md#finding) from its normal report.
- PatchSight reads what Trivy hid and keeps it visible.

Limits:

- The feature is **off by default**.
- It works for image scans only (container findings). It does not work for packages of a host or for language packages (see "Not covered").
- A "host" in this page always means a monitored computer. An [image](GLOSSARY.md#container-image) is the package that a container starts from.

## What happens to a finding

| VEX status | Effect |
| --- | --- |
| `not_affected`, `fixed` | The finding moves to the lowest priority [tier](GLOSSARY.md#tier), called Plan. It stays in every list. It gets the label "Maintainer says: not affected - <statement>". It also gets a link to the source, when Trivy gives an https source. |
| `affected`, `under_investigation` | The finding gets a label only. Nothing else changes. Trivy does not hide these findings, so it normally reports no statement for them. |

A lowered finding is never hidden. PatchSight still counts it. The severity totals, the status API totals and the
[MCP](GLOSSARY.md#mcp) totals do not change. Only the tier of the finding changes. This matters because a total that
drops without a visible reason would hide risk.

## When a finding is never lowered

VEX lowers only while **both** exploit feeds have data: set `kev_url` and `epss_url` in `[exploit]` (see [CONFIG.md](CONFIG.md)). Both are empty by default.
While one feed has no data (never downloaded, or switched off), PatchSight cannot know that a CVE is not exploited, so it lowers nothing.

With data in both feeds, PatchSight still does not lower a finding in these three cases:

1. The CVE is on the [CISA KEV](GLOSSARY.md#kev) list. This list names CVEs that attackers use now. PatchSight gets it from the `[exploit]` feeds (see [CONFIG.md](CONFIG.md)).
2. The CVE has an [EPSS](GLOSSARY.md#epss) score of `vex.epss_floor` or more. The default is 0.10. The EPSS score is a number from 0 to 1. It is the estimated chance that attackers use the CVE soon. 0.10 means 10 percent. No such limit existed in the code before. This one is new.
3. A human made a [contextual assessment](GLOSSARY.md#assessment) for the finding. Any state counts. For the states "affected" and "under investigation", the finding keeps its normal tier.

In these cases the label reads "not lowered".

One image can hold the same package twice, for example one Go library in two programs. When only one of them has a statement, the finding is not lowered.

PatchSight decides this when a page is read. So a change in KEV or EPSS data takes effect without a new scan.

## Trust rules

Why: a VEX statement is text from outside. An attacker could try to put harmful text in it.
So PatchSight treats all VEX text as untrusted.

- PatchSight cleans the statement, the source and the URL. It removes control characters (hidden characters that are not text) and invalid UTF-8 (broken text encoding).
- PatchSight cuts the length: the statement to 300 characters, the source to 120 characters.
- The URL must be plain https.
- The CVE id and the package name go through the same checks as for any Trivy finding.
- The web pages escape all of this text. Escaping means a page shows the text as text and never runs it.
- PatchSight keeps only four statuses: `not_affected`, `fixed`, `affected`, `under_investigation`.

## Turn the feature on

Why: the feature needs three other settings first. Without them, PatchSight refuses to start.

Requirements:

- `trivy.enabled` must be `true`.
- `images.registries` must list at least one image [registry](GLOSSARY.md#registry). Set both in the PatchSight config file (see [CONFIG.md](CONFIG.md) and the section "Trivy vulnerability DB" in [RUNBOOK.md](RUNBOOK.md)).

Steps:

1. Open the PatchSight config file. In a standard install this is `/opt/patchsight/config.toml` on the Docker host.
2. Add or change the `[vex]` section. This is the full section with its default values:

   ```toml
   [vex]
   enabled = false
   sources = ["oci", "repo"]
   repo_urls = ["https://github.com/aquasecurity/vexhub"]
   refresh = "24h"       # 1h..168h
   epss_floor = 0.10     # greater than 0, at most 1
   ```

3. Change `enabled = false` to `enabled = true`.
4. Restart PatchSight.
5. Check one real scan (next section).

Meaning of the keys:

| Key | Meaning |
| --- | --- |
| `enabled` | `true` turns the feature on. Default `false`. |
| `sources` | `oci`: statements attached to the image ([attestations](GLOSSARY.md#attestation)). PatchSight finds them in the registry of the image during the scan. `repo`: VEX repositories (collections of VEX statements). You can use one or both. |
| `repo_urls` | The VEX repositories to download. The default is the VEX Hub, the public collection of the Trivy project. |
| `refresh` | How often PatchSight downloads the repositories. Range 1 hour to 168 hours. |
| `epss_floor` | The EPSS score from which a finding is never lowered. Greater than 0 and at most 1. |
| `allow_http` | Lab only. Allows plain http for the URLs. Never use it in production. |

An image is scanned again when the Trivy vulnerability database changes. So new VEX data arrives at the next
scan that the database change starts. It does not arrive at once.

## Check one real scan

Why: the flags and the report fields in the code come from the Trivy documentation. Nobody tested them with a real Trivy.

1. Turn the feature on for a test image whose maker publishes VEX statements.
2. Wait for the next scan of that image.
3. Open the `/vulns` page in the PatchSight web UI.
4. Look for a finding with the label "Maintainer says: not affected". If you see it, the feature works.
5. If you see no label, open the PatchSight log and look for scan errors. Do not use the feature in production until a label appears.

## Network connections (egress)

Why: [egress](GLOSSARY.md#egress-allowlist) means traffic that leaves your network. A firewall must allow these connections, or the feature fails.

| Source | Host to allow | Port | Why |
| --- | --- | --- | --- |
| `oci` | The registry of each scanned image. You already need it for image scans. | 443 | Trivy fetches VEX attestations from there, as OCI referrers. |
| `repo` | `github.com` | 443 | The default VEX Hub is a GitHub repository. `trivy vex repo download` also fetches from `raw.githubusercontent.com` and from GitHub release and API addresses, as Trivy decides. |
| `repo` with other `repo_urls` | The host of each other URL in `repo_urls` | 443 | Each entry names its own host. |

If the Docker host has no internet access, mirror the VEX repository on a host inside your network. A mirror is a copy of the data on your own server.
Then set `repo_urls` to the mirror URL. To test a mirror, open its URL from the Docker host, for example with `curl`.

The full list of every outbound connection of PatchSight is in [RUNBOOK.md](RUNBOOK.md), section 2.

## Not covered

- Packages of host operating systems and language packages of hosts (`trivy sbom`). Not implemented. PatchSight stores host findings and groups them in tables that other work also uses. VEX repositories match by [purl](GLOSSARY.md#purl) (a standard name for a package). That would work for hosts. But it needs a second change to storage and grouping. The decision was: image scans first.
- Local VEX files and `sbom-ref` (a link from a report to its package list).
- Trivy versions other than the one in the Dockerfile. See "Read this first" at the top.

## For developers

The text below holds details that admins do not need.

- Trivy flags that PatchSight adds to an image scan: `--vex oci`, `--vex repo --skip-vex-repo-update`, `--show-suppressed`. The report fields come from the Trivy documentation: the `ExperimentalModifiedFindings` array with `Status`, `Statement`, `Source` and `Finding`. PatchSight accepts `ModifiedFindings` too.
- Scans never download repositories.
- A periodic job (`internal/vexrefresh`, like the database refresh) runs `trivy vex repo download` into a temporary cache directory inside `trivy.cache_dir`. Then it swaps the `vex/` directory in. If the download fails, the old copy stays.
- The job saves the time and the result of each try in the database (table `vex_feed`), as the KEV, EPSS, vendor and Arch feeds do. After a failed download it tries again after 5 minutes. The wait doubles at each failure in a row, up to 1 hour (or `refresh`, if that is shorter). It does not wait for the full `refresh`. A good download resets the wait. The log line of a failure has the count of failures, the time of the last good download and the wait. A restart does not start a download that is not due. `patchsight doctor` shows the line `feed-vex`: a WARN when the repositories were never downloaded, when the last download is older than 2 times `refresh`, or when the last try failed.
- PatchSight writes the VEX repository config (`.trivy/vex/repository.yaml`) from `repo_urls` into the private HOME directory of each Trivy process.
- An OCI attestation belongs to one image repository. The image repository of a scan reference comes from the host that runs the image. Sometimes hosts reach one [digest](GLOSSARY.md#digest) through more than one distinct image repository. A digest is a fingerprint of an image. Then PatchSight drops the VEX statements of that digest and stores them empty. It scans an already stored digest again without them.
- In the same case, a failing reference of such a digest never replaces a good scan made through another reference. PatchSight tries the other references first, up to 3.
- After a good download of the repositories, every image that carries a VEX statement is scanned again. So a withdrawn statement does not wait for a new vulnerability database.
- The KEV and EPSS feeds (section `[exploit]`, not `[vex]`) are refused when their data date lies in the future (more than one day), or when the KEV `count` field does not match the number of entries. A future date that is already stored does not block later feeds.
- The KEV and EPSS feeds are also refused when their data date is older than the stored date. They are also refused when their row count is below half of the stored count, if the stored count is 100 or more. This rule is here because the "never lowered" check depends on these feeds.
