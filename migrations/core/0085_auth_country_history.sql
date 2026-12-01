CREATE TABLE auth_oidc_country_history (
 id INTEGER PRIMARY KEY,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 session_id TEXT NOT NULL,
 country TEXT NOT NULL,
 UNIQUE (person_id, session_id, country)
);
CREATE INDEX auth_oidc_country_recent ON auth_oidc_country_history(person_id,id DESC);
CREATE TRIGGER auth_oidc_country_trim AFTER INSERT ON auth_oidc_country_history
BEGIN
 DELETE FROM auth_oidc_country_history WHERE person_id=NEW.person_id AND id IN (
  SELECT id FROM auth_oidc_country_history WHERE person_id=NEW.person_id ORDER BY id DESC LIMIT -1 OFFSET 20
 );
END;
