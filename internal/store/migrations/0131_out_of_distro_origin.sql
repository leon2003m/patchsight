-- The package-source pages (/sources) group out_of_distro by origin: this index serves that grouping.
CREATE INDEX IF NOT EXISTS out_of_distro_origin ON out_of_distro(origin, host);
