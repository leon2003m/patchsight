-- First seen of a container finding is derived at read time from container_deploy and
-- image_life (internal/store/combined_cont_seen.go); nothing new is stored. This index
-- finds the deployments of one container (host, name) in order, without reading the
-- other containers of the host.
CREATE INDEX cd_container ON container_deploy(host_id, container, from_at);
