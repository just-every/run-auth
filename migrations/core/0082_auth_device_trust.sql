CREATE TABLE auth_linux_devices (
 id TEXT PRIMARY KEY,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 public_key TEXT NOT NULL,
 label TEXT NOT NULL,
 session_id TEXT,
 pairing_id TEXT,
 paired_at INTEGER NOT NULL,
 last_issued_at INTEGER,
 checked_at INTEGER,
 revoked_at INTEGER
);
CREATE INDEX auth_linux_devices_person ON auth_linux_devices(person_id, session_id);

CREATE TABLE auth_oidc_device_policies (
 app_id TEXT PRIMARY KEY REFERENCES auth_oidc_clients(app_id) ON DELETE CASCADE,
 max_age_seconds INTEGER NOT NULL CHECK(max_age_seconds BETWEEN 5 AND 900)
);
