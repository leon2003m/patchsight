-- SyncUpstreamWait runs after every collection and reads the digests that still hold a waiting finding. Without
-- this index it reads all of image_findings for that (about 0.6 s at 1.5M findings).
CREATE INDEX image_findings_waiting ON image_findings(digest) WHERE waiting_fix<>'';
