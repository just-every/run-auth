ALTER TABLE auth_request_policies ADD COLUMN require_manager INTEGER NOT NULL DEFAULT 0 CHECK(require_manager IN (0,1));
ALTER TABLE auth_access_requests ADD COLUMN manager_id TEXT;
ALTER TABLE auth_access_requests ADD COLUMN manager_approval_id TEXT;
ALTER TABLE auth_access_requests ADD COLUMN manager_approval_version INTEGER;
