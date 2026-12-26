-- An offline AI backend (HTTP 404 from the gateway, or no connection) was cached as a failed extraction,
-- and after 5 failures such a CVE was never asked again. Delete these rows: no row means pending.
DELETE FROM cve_preconditions WHERE status='failed'
  AND (last_error='llm: unexpected status 404' OR last_error LIKE 'llm: request: %: dial %');
