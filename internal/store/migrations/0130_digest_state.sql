-- digest_state: what the weekly digest mail remembers between runs (internal/store/digest.go).
-- 'last_week' is the UTC week number of the last digest that was sent, 'last_act_now' the act-now
-- total in it. A restart reads them, so a week gets one digest.
CREATE TABLE digest_state (k TEXT PRIMARY KEY, v TEXT NOT NULL) STRICT;
