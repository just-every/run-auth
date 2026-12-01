-- Keep the password recipe separate from the existing SAML and OIDC settings.
CREATE TABLE auth_swa_apps (
 app_id TEXT PRIMARY KEY REFERENCES auth_apps(id) ON DELETE CASCADE,
 username_selector TEXT NOT NULL,
 password_selector TEXT NOT NULL
);

CREATE TABLE auth_swa_credentials (
 app_id TEXT NOT NULL REFERENCES auth_swa_apps(app_id) ON DELETE CASCADE,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 sealed_credential TEXT NOT NULL,
 PRIMARY KEY(app_id,person_id)
);
