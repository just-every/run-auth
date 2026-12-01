-- Each organization controls one SSH CA and its own server-group mappings.
CREATE TABLE auth_ssh_ca (
 id INTEGER PRIMARY KEY CHECK(id=1),
 public_key TEXT NOT NULL,
 sealed_private TEXT NOT NULL
);
CREATE TABLE auth_ssh_targets (
 id TEXT PRIMARY KEY,
 name TEXT NOT NULL UNIQUE COLLATE NOCASE,
 group_id TEXT NOT NULL REFERENCES auth_groups(id) ON DELETE CASCADE
);
CREATE INDEX auth_ssh_targets_group ON auth_ssh_targets(group_id);
-- Mapping a group to a server changes the proof required for group decisions.
CREATE TRIGGER auth_ssh_target_added AFTER INSERT ON auth_ssh_targets
 BEGIN UPDATE auth_role_epoch SET epoch=epoch+1 WHERE id=1; END;
CREATE TRIGGER auth_ssh_target_removed AFTER DELETE ON auth_ssh_targets
 BEGIN UPDATE auth_role_epoch SET epoch=epoch+1 WHERE id=1; END;
