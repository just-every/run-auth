-- A verified case can issue one temporary pass, using the same local custody as onboarding.
CREATE TABLE auth_recovery_case_passes (
 case_id TEXT PRIMARY KEY REFERENCES auth_role_cases(id) ON DELETE CASCADE,
 request_id TEXT NOT NULL UNIQUE REFERENCES auth_temporary_pass_requests(id) ON DELETE CASCADE
);
