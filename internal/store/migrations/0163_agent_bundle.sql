-- The fingerprint of the agent scripts a host reported (item patchsight.agent.bundle), '' = none.
ALTER TABLE hosts ADD COLUMN agent_bundle TEXT NOT NULL DEFAULT '';
