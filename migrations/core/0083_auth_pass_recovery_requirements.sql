-- The replacement requirement survives loss of an installation-local pass.
CREATE TABLE auth_pass_recovery_requirements (
 person_id TEXT PRIMARY KEY NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE
);
INSERT OR IGNORE INTO auth_pass_recovery_requirements(person_id)
 SELECT t.person_id FROM auth_temporary_passes t
 JOIN auth_recovery_case_passes b ON b.request_id=t.request_id
 JOIN auth_role_cases c ON c.id=b.case_id AND c.person_id=t.person_id
 WHERE c.state='verified' AND t.completed_at IS NULL;
