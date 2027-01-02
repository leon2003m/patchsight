-- Multi-tenancy step 1 (docs/TENANTS.md): which tenant and inventory source a host
-- belongs to, set by the collector on every refresh. tenant_id NULL = unassigned
-- or ambiguous (only global admins will see such a host). Existing hosts become
-- part of the implicit tenant "default" until the next refresh decides again.
ALTER TABLE hosts ADD COLUMN tenant_id TEXT;
ALTER TABLE hosts ADD COLUMN source_id TEXT NOT NULL DEFAULT 'default';
UPDATE hosts SET tenant_id = 'default';
CREATE INDEX idx_hosts_tenant ON hosts(tenant_id);

-- Counts of the last refresh: hosts matching no tenant / more than one tenant.
ALTER TABLE refresh_state ADD COLUMN unassigned_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE refresh_state ADD COLUMN ambiguous_count  INTEGER NOT NULL DEFAULT 0;
