CREATE TABLE auth_mfa_report_schedules (
 id TEXT PRIMARY KEY,
 group_id TEXT NOT NULL REFERENCES auth_groups(id) ON DELETE CASCADE,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 next_at INTEGER NOT NULL,
 created_at INTEGER NOT NULL,
 disabled_at INTEGER
);
CREATE INDEX auth_mfa_report_schedules_due ON auth_mfa_report_schedules(next_at) WHERE disabled_at IS NULL;

CREATE TABLE auth_mfa_report_recipients (
 schedule_id TEXT NOT NULL REFERENCES auth_mfa_report_schedules(id) ON DELETE CASCADE,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 email TEXT NOT NULL,
 PRIMARY KEY(schedule_id,person_id)
);

CREATE TABLE auth_mfa_report_runs (
 id TEXT PRIMARY KEY,
 schedule_id TEXT NOT NULL REFERENCES auth_mfa_report_schedules(id) ON DELETE CASCADE,
 due_at INTEGER NOT NULL,
 captured_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 row_count INTEGER NOT NULL,
 UNIQUE(schedule_id,due_at)
);
CREATE INDEX auth_mfa_report_runs_expiry ON auth_mfa_report_runs(expires_at);

CREATE TABLE auth_mfa_report_rows (
 run_id TEXT NOT NULL REFERENCES auth_mfa_report_runs(id) ON DELETE CASCADE,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 snapshot TEXT NOT NULL,
 PRIMARY KEY(run_id,person_id)
);
CREATE INDEX auth_mfa_report_rows_person ON auth_mfa_report_rows(person_id);

CREATE TABLE auth_mfa_report_deliveries (
 run_id TEXT NOT NULL REFERENCES auth_mfa_report_runs(id) ON DELETE CASCADE,
 person_id TEXT NOT NULL REFERENCES oa_operators(id) ON DELETE CASCADE,
 state TEXT NOT NULL CHECK(state IN ('pending','dispatching','sent','failed','refused')),
 PRIMARY KEY(run_id,person_id)
);
CREATE INDEX auth_mfa_report_deliveries_pending ON auth_mfa_report_deliveries(run_id) WHERE state='pending';
