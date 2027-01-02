-- Docker compose labels of a container (com.docker.compose.project.working_dir and
-- .config_files), reported by the docker item (internal/inventory.ParseDocker). Empty =
-- not reported (old agent) or not valid. Untrusted host input: only list_fix_actions reads
-- them, for an automation that needs the compose directory.
ALTER TABLE containers ADD COLUMN compose_working_dir TEXT NOT NULL DEFAULT '';
ALTER TABLE containers ADD COLUMN compose_config_files TEXT NOT NULL DEFAULT '';
