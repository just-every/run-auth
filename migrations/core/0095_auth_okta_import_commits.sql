-- Keep the applied fingerprint after retention or erasure removes source data.
-- This marker contains no person or source record and outlives its batch.
CREATE TABLE auth_okta_import_commits (
 file_hash TEXT PRIMARY KEY NOT NULL,
 batch_id TEXT NOT NULL UNIQUE,
 carried_users INTEGER
);
INSERT INTO auth_okta_import_commits(file_hash,batch_id,carried_users)
 SELECT b.file_hash,b.id,json_extract(d.detail,'$.entities.users.carried')
 FROM auth_import_batches b LEFT JOIN auth_activity a ON a.event='okta_workforce_imported' AND a.subject_id=b.id
 LEFT JOIN auth_activity_details d ON d.activity_id=a.id WHERE b.format='okta-workforce';
INSERT INTO auth_import_okta(batch_id,snapshot)
 SELECT b.id,d.detail FROM auth_import_batches b JOIN auth_activity a ON a.subject_id=b.id AND a.event='okta_workforce_imported'
 JOIN auth_activity_details d ON d.activity_id=a.id WHERE b.format='okta-workforce' AND json_extract(d.detail,'$.batchId')=b.id;
