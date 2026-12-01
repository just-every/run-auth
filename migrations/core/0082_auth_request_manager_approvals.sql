-- Separate tables let existing employer namespaces acquire the feature on open.
CREATE TABLE auth_request_manager_policies (
 app_id TEXT PRIMARY KEY NOT NULL REFERENCES auth_request_policies(app_id) ON DELETE CASCADE
);
CREATE TABLE auth_request_manager_steps (
 request_id TEXT PRIMARY KEY NOT NULL REFERENCES auth_access_requests(id) ON DELETE CASCADE,
 manager_id TEXT NOT NULL,
 manager_source TEXT NOT NULL,
 manager_set_at INTEGER NOT NULL,
 approval_id TEXT REFERENCES auth_decision_operations(id),
 approved_version INTEGER
);
CREATE TRIGGER auth_request_manager_step_update AFTER UPDATE ON auth_request_manager_steps
 BEGIN UPDATE auth_role_epoch SET epoch=epoch+1 WHERE id=1; END;
