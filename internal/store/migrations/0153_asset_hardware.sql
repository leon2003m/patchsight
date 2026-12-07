-- The optional hardware model of a firmware or software asset (hardware_cpe in
-- the assets file). '' = not named.
ALTER TABLE assets ADD COLUMN hw_vendor TEXT NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN hw_product TEXT NOT NULL DEFAULT '';
