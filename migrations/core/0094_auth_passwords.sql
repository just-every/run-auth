-- Published settings are versioned per employer. Credential verifiers stay local.
CREATE TABLE auth_password_policy_versions (
 sequence INTEGER PRIMARY KEY,
 revision TEXT NOT NULL UNIQUE,
 settings TEXT NOT NULL
);

-- Both password modes share the verifier table. Legacy group triggers
-- govern group-only installations; a published policy owns future eligibility.
DROP TRIGGER auth_password_membership_removed;
DROP TRIGGER auth_password_group_disabled;

CREATE TRIGGER auth_password_membership_removed AFTER DELETE ON auth_group_members
WHEN NOT EXISTS(SELECT 1 FROM auth_password_policy_versions)
 AND EXISTS(SELECT 1 FROM auth_password_groups WHERE group_id=OLD.group_id)
BEGIN
 UPDATE auth_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE person_id=OLD.person_id AND revoked_at IS NULL AND amr LIKE '%"pwd"%'
 AND NOT EXISTS(
  SELECT 1 FROM auth_group_members m JOIN auth_password_groups g ON g.group_id=m.group_id
  WHERE m.person_id=OLD.person_id
 );
END;

CREATE TRIGGER auth_password_group_disabled AFTER DELETE ON auth_password_groups
WHEN NOT EXISTS(SELECT 1 FROM auth_password_policy_versions)
BEGIN
 UPDATE auth_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE revoked_at IS NULL AND amr LIKE '%"pwd"%'
 AND person_id IN (SELECT person_id FROM auth_group_members WHERE group_id=OLD.group_id)
 AND NOT EXISTS(
  SELECT 1 FROM auth_group_members m JOIN auth_password_groups g ON g.group_id=m.group_id
  WHERE m.person_id=auth_sessions.person_id
 );
END;

CREATE TRIGGER auth_password_person_deleted BEFORE DELETE ON oa_operators
BEGIN
 DELETE FROM auth_password_credentials WHERE person_id=OLD.id;
END;
