-- Keyed audit chain (see internal/store/audit.go). keyed=0: hash is the plain
-- SHA-256 chain of the older releases (all existing rows stay as they are and
-- keep verifying). keyed=1: hash is HMAC-SHA256 under the key from
-- audit_key_file, which a database writer does not have.
ALTER TABLE audit_log ADD COLUMN keyed INTEGER NOT NULL DEFAULT 0;
