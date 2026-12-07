-- The crypto library inventory reads the image findings by package name and installed version and counts
-- the digests: a covering index, so that it never touches the table rows.
CREATE INDEX image_findings_pkgver ON image_findings(pkg, installed, digest);
