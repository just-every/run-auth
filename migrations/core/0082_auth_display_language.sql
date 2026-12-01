CREATE TABLE auth_display_languages (
 person_id TEXT PRIMARY KEY NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 language TEXT NOT NULL CHECK (language IN ('en','es','ar'))
);
