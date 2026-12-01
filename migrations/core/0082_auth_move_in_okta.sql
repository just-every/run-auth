-- Preview data shares the lifetime of its staging batch and carries no live access.
CREATE TABLE auth_import_okta (
 batch_id TEXT PRIMARY KEY NOT NULL REFERENCES auth_import_batches(id) ON DELETE CASCADE,
 snapshot TEXT NOT NULL
);
