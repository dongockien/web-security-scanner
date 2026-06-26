ALTER TABLE scan_tasks
ADD COLUMN parent_task_id UUID REFERENCES scan_tasks(id) ON DELETE CASCADE;

CREATE INDEX idx_scan_tasks_parent_task_id ON scan_tasks(parent_task_id);

ALTER TABLE scans ADD COLUMN completed_tasks INT DEFAULT 0;
