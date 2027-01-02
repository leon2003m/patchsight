-- containers.image_version: the OCI label org.opencontainers.image.version of the image ("" = none). Main
-- software uses it as the installed version of a container whose image tag is no version.
ALTER TABLE containers ADD COLUMN image_version TEXT NOT NULL DEFAULT '';
