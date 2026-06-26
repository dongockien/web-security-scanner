DROP INDEX IF EXISTS idx_scan_tasks_next_retry_at;
ALTER TABLE scan_tasks DROP COLUMN IF EXISTS next_retry_at;
