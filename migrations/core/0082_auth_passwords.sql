CREATE TABLE auth_passwords (
 person_id TEXT PRIMARY KEY NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 person_version INTEGER NOT NULL,
 revision TEXT NOT NULL,
 salt TEXT NOT NULL,
 digest TEXT NOT NULL,
 failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK(failed_attempts BETWEEN 0 AND 10)
);
