-- Maintainer VEX lowers only while the KEV and EPSS feeds have data: the stored act-now counts
-- (digest_act) were built without that rule. Mark the funnel units stale, so start-up rebuilds them.
DELETE FROM summary_state WHERE k='funnel';
