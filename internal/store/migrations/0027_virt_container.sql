-- Container type of a host as reported by the agent item patchsight.virt.container
-- (systemd-detect-virt -c): lxc, docker, ... Empty = unknown (item missing or invalid)
-- or "none" = reported not to be a container. Only a container type from the fixed
-- allow-list (inventory.ParseVirtContainer) marks the kernel packages of the host as
-- without effect (docs/KERNEL-NOISE.md, "Containers").
ALTER TABLE hosts ADD COLUMN virt_container TEXT NOT NULL DEFAULT '';
