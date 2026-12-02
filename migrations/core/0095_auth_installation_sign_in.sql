-- An installation's public first-run contact travels with its archive.
-- This row contains no owner email, credentials, or private Auth settings.
CREATE TABLE auth_installation_sign_in (
 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
 email TEXT
);

-- Move the setting from an installation already started with the company hook.
INSERT INTO auth_installation_sign_in(singleton,email)
 SELECT 1,json_extract(value,'$.email') FROM auth_settings WHERE key='installation_sign_in';
DELETE FROM auth_settings WHERE key='installation_sign_in';
