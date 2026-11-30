-- Machine type of a host as reported by the agent item patchsight.virt.machine
-- (systemd-detect-virt -v): a VM type from the allow-list (inventory.MachineTypes: kvm,
-- vmware, ...), "none" = physical hardware, empty = unknown (item missing or invalid).
-- Together with hosts.virt_container it drives the machine type filter on /vulns
-- (Docker/OCI, LXC/system container, VM, physical, unknown).
ALTER TABLE hosts ADD COLUMN virt_machine TEXT NOT NULL DEFAULT '';
