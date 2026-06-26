DROP INDEX IF EXISTS idx_scan_tasks_parent_task_id;
ALTER TABLE scan_tasks DROP COLUMN parent_task_id;
