-- Migration up: Add workload_type to scan_tasks

ALTER TABLE scan_tasks ADD COLUMN workload_type VARCHAR(50) NOT NULL DEFAULT 'passive';
