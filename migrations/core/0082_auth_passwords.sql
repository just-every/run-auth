-- Published settings are versioned per employer. Credential verifiers stay local.
CREATE TABLE auth_password_policy_versions (
 sequence INTEGER PRIMARY KEY,
 revision TEXT NOT NULL UNIQUE,
 settings TEXT NOT NULL
);

CREATE TABLE auth_password_credentials (
 person_id TEXT PRIMARY KEY NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 revision TEXT NOT NULL,
 salt TEXT NOT NULL,
 verifier TEXT NOT NULL,
 failed_attempts INTEGER NOT NULL DEFAULT 0,
 locked_until INTEGER
);

CREATE TRIGGER auth_password_person_version AFTER UPDATE OF version ON oa_operators
WHEN NEW.version<>OLD.version
BEGIN
 DELETE FROM auth_password_credentials WHERE person_id=NEW.id;
END;
