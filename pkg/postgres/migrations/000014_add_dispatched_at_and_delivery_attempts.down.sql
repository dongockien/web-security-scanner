ALTER TABLE scan_tasks DROP COLUMN IF EXISTS dispatched_at;
ALTER TABLE scan_tasks DROP COLUMN IF EXISTS delivery_attempts;
