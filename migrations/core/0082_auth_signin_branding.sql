CREATE TABLE auth_signin_branding (
 singleton INTEGER PRIMARY KEY CHECK (singleton=1),
 revision TEXT NOT NULL,
 draft TEXT,
 published TEXT,
 -- SQL NULL means no rollback. The JSON null value represents stock Auth copy.
 previous TEXT
);
