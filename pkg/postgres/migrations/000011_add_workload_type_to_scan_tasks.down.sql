-- Migration down: Drop workload_type from scan_tasks

ALTER TABLE scan_tasks DROP COLUMN IF EXISTS workload_type;
