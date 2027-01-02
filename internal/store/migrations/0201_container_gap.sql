-- Container gaps (inventory/containergap.go). docker_gap names why the containers of a host are not covered
-- on purpose ('' = none); docker_state is then 'not-covered'. docker_gap_users: the users without a
-- rootless Podman snapshot, comma separated.
ALTER TABLE hosts ADD COLUMN docker_gap TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN docker_gap_users TEXT NOT NULL DEFAULT '';
