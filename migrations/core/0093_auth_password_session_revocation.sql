-- End password sessions when the last enabled membership is lost. Preserve
-- the credential for a future sign-in if the employer opts the person in again.
CREATE TRIGGER auth_password_membership_removed AFTER DELETE ON auth_group_members
WHEN EXISTS(SELECT 1 FROM auth_password_groups WHERE group_id=OLD.group_id)
BEGIN
 UPDATE auth_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE person_id=OLD.person_id AND revoked_at IS NULL AND amr LIKE '%"pwd"%'
 AND NOT EXISTS(
  SELECT 1 FROM auth_group_members m JOIN auth_password_groups g ON g.group_id=m.group_id
  WHERE m.person_id=OLD.person_id
 );
END;

CREATE TRIGGER auth_password_group_disabled AFTER DELETE ON auth_password_groups
BEGIN
 UPDATE auth_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)*1000
 WHERE revoked_at IS NULL AND amr LIKE '%"pwd"%'
 AND person_id IN (SELECT person_id FROM auth_group_members WHERE group_id=OLD.group_id)
 AND NOT EXISTS(
  SELECT 1 FROM auth_group_members m JOIN auth_password_groups g ON g.group_id=m.group_id
  WHERE m.person_id=auth_sessions.person_id
 );
END;

-- Cover sessions created before the revocation triggers were installed.
UPDATE auth_sessions SET revoked_at=CAST(strftime('%s','now') AS INTEGER)*1000
WHERE revoked_at IS NULL AND amr LIKE '%"pwd"%'
AND NOT EXISTS(
 SELECT 1 FROM auth_group_members m JOIN auth_password_groups g ON g.group_id=m.group_id
 WHERE m.person_id=auth_sessions.person_id
);
