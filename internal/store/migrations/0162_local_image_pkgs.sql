-- The OS package list of a container image that was built on the host (no registry digest),
-- from the item patchsight.docker.image.pkgs. One row per content key: "digest" is the SHA-256 of
-- the image ID, the OS and the package rows (inventory.LocalImage.Digest). It takes the place of the
-- registry digest in containers.image_digest and image_scans.digest, so the stored scan of the image is
-- shared by every container with the same content. pkgs holds one package per line, five tab separated
-- fields (name, version, arch, source, source version). Rows nobody references any more are pruned
-- with the image scans (PruneImages).
CREATE TABLE local_image_pkgs (
    digest     TEXT PRIMARY KEY,
    image_id   TEXT NOT NULL,
    format     TEXT NOT NULL,
    os_id      TEXT NOT NULL,
    os_version TEXT NOT NULL,
    pretty     TEXT NOT NULL,
    rejected   INTEGER NOT NULL,
    pkgs       TEXT NOT NULL,
    created_at TEXT NOT NULL
) STRICT;

-- A container with a registry digest that is scanned from the package list in place of the registry (the registry
-- does not have the image, the registry is not allowed, or its scan failed): registry_digest and registry_ref
-- are the digest and the scan reference of the registry scan. The image scanner keeps trying it, and the
-- scan result is kept while a container names it. When it works, the registry result wins again.
ALTER TABLE containers ADD COLUMN registry_digest TEXT NOT NULL DEFAULT '';
ALTER TABLE containers ADD COLUMN registry_ref TEXT NOT NULL DEFAULT '';
