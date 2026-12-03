-- 0054_add_is_tester_to_users.sql
-- Adds per-company Tester / QA flag and audit metadata to the tenant users table.

ALTER TABLE users ADD COLUMN IF NOT EXISTS is_tester TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS tester_set_by BIGINT UNSIGNED NULL DEFAULT NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS tester_set_at DATETIME(3) NULL DEFAULT NULL;
