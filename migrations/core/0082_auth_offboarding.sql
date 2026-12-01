-- The termination and its SCIM scope commit together. Provisioning jobs may
-- be retried or superseded independently of this record of the leaver event.
CREATE TABLE auth_offboarding_plans (
 id TEXT PRIMARY KEY,
 person_id TEXT NOT NULL REFERENCES oa_operators(id),
 started_at INTEGER NOT NULL
);
CREATE INDEX auth_offboarding_person ON auth_offboarding_plans(person_id,started_at);
CREATE TABLE auth_offboarding_apps (
 plan_id TEXT NOT NULL REFERENCES auth_offboarding_plans(id),
 app_id TEXT NOT NULL REFERENCES auth_apps(id),
 dispatched_at INTEGER,
 verified_at INTEGER,
 operation TEXT CHECK(operation IN ('deactivate','delete','none')),
 PRIMARY KEY(plan_id,app_id)
);
CREATE INDEX auth_provisioning_claims ON auth_provisioning(app_id,subject_type,subject_id,claimed_until)
 WHERE claimed_until IS NOT NULL;
