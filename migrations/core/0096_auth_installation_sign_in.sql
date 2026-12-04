-- Public company support only. Owner identity and private settings stay separate.
CREATE TABLE auth_installation_sign_in (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  email TEXT
);
