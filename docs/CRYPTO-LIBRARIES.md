# Cryptography library inventory

Why: a break in a cryptographic algorithm or library can be announced before a CVE exists.
When the news names a library or a version, you must find every affected host and image at once.
This page shows which hosts and container images run which cryptography library, in which version.

## What it shows

The page `/cryptography/libraries` lists one row for each library version:

| Column | Meaning |
| --- | --- |
| Family | The library family, for example OpenSSL or GnuTLS. |
| Package | The package name, for example `libssl3`. |
| Kind | Where the package comes from: `os` (a dpkg package of a host, or an OS package of an image), `pypi`, `npm`, `composer`, `golang`, `java`, `cargo` or `nuget`. |
| Version | The installed version, as the package manager reports it. |
| Hosts | The number of hosts that run this version. |
| Images | The number of container images that contain this version. |

Each row links to a page that lists the hosts and the images of that version.
A host name links to the host page. An image links to the image page.

All columns sort on the server over all rows. The page has a page-size selector.

## Search

The search box takes a name part and an optional version test:

- `openssl` shows every library whose family or package name contains `openssl`.
- `openssl < 3.0.13` shows the versions that are older than 3.0.13.
- `libssl3 <= 3.0.11`, `>`, `>=` and `=` work the same way.
- `openssl 3.0.11` is the same as `openssl = 3.0.11`.
- `< 3.0.13` alone tests every library.

How versions are compared:

- The comparison is the Debian one. It also works for Python, npm and Alpine versions.
- An epoch (`1:`) is ignored, unless your version has one.
- For `os` packages, a version without `-` is compared with the upstream part only.
  So `< 3.0.13` matches `3.0.11-1~deb12u2`, and `= 3.0.11` matches every build of 3.0.11.
- A version that is `unknown` always matches. It cannot be ruled out.
- Distribution builds carry backported fixes. An old version number can be safe.
  Use the list to find the candidates, then check the distribution notes.

## Where the data comes from

PatchSight does not collect anything new for this page.

- Hosts: the package list of each host (dpkg) and the language package list (Python, npm, PHP composer, Rust cargo, Go modules, Java Maven).
- Images: the packages that the Trivy report of an image names in a finding.

Limits you must know:

- **Images**: PatchSight stores only the packages that have a finding. A library without a known vulnerability is not in the image list.
  A missing image row never means "not installed".
- **Hosts without a current list**: a host whose package list is old, cut off or missing is not read.
  The page shows how many hosts this is. A library on these hosts is not shown.
- **Language packages on hosts**: Python, npm, composer, cargo, Go and Maven packages are known. They come from the lockfiles and jar files that the host scanner reads. The Maven ecosystem of a host shows as kind `java`. The "not scanned" marker row of a lockfile never matches a library. .NET libraries are matched in images only.
- **RPM and Alpine hosts**: the host inventory is dpkg only. RPM and Alpine packages are visible in images only.
- A tenant sees only its own hosts and the images that run on them.

## Change the package list

The list is built in and on by default. Change it in `[cryptography_libs]`:

```toml
[cryptography_libs]
disable = ["Botan"]

[[crypto_libs.family]]
name = "Company crypto"
os = ["libcompany-crypto*"]
pypi = ["company-crypto"]
```

- `disable` is a list of built-in family names to remove. An unknown name is an error.
- A `[[crypto_libs.family]]` block adds a family. With the name of a built-in family, it replaces that family.
- A pattern is a package name, or a prefix with one `*` at the end. Case does not matter.
- The lists are `os`, `pypi`, `npm`, `composer`, `golang`, `java`, `cargo` and `nuget`.

Image reports do not name the ecosystem of a package. An image package is tried against all lists.

The built-in families are OpenSSL, GnuTLS, libgcrypt, NSS, LibreSSL, BoringSSL, wolfSSL, mbed TLS, libsodium, Nettle, Botan,
Crypto++, OpenSSH, liboqs, Python cryptography, Bouncy Castle, Go crypto, Node crypto, Rust crypto and PHP crypto.
The `-dev` and `-doc` packages of a library (for example `libssl-dev`) are listed too.

## Speed

The page reads index ranges of the package tables. It does not scan them.
The migration `0150_crypto_libs_image_pkg_idx.sql` adds one index on the image findings for this.
