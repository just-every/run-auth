CREATE TABLE auth_network_zones (
 app_id TEXT PRIMARY KEY REFERENCES auth_apps(id) ON DELETE CASCADE,
 ranges TEXT NOT NULL,
 revision TEXT NOT NULL
);

CREATE INDEX auth_oidc_codes_client ON auth_oidc_codes(client_id);
