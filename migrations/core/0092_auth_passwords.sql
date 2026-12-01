-- Web password compatibility is disabled until a group is explicitly enabled.
CREATE TABLE auth_password_groups (
 group_id TEXT PRIMARY KEY REFERENCES auth_groups(id) ON DELETE CASCADE
);

CREATE TABLE auth_password_credentials (
 person_id TEXT PRIMARY KEY REFERENCES oa_operators(id),
 revision TEXT NOT NULL,
 salt TEXT NOT NULL,
 verifier TEXT NOT NULL,
 failed_attempts INTEGER NOT NULL DEFAULT 0,
 locked_until INTEGER NOT NULL DEFAULT 0
);

-- Suspension, identity changes and passkey recovery invalidate old credentials.
CREATE TRIGGER auth_password_version AFTER UPDATE OF version ON oa_operators
WHEN NEW.version<>OLD.version
BEGIN
 DELETE FROM auth_password_credentials WHERE person_id=NEW.id;
END;
