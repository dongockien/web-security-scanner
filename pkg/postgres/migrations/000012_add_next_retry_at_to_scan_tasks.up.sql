ALTER TABLE scan_tasks ADD COLUMN next_retry_at TIMESTAMP WITH TIME ZONE;
CREATE INDEX idx_scan_tasks_next_retry_at ON scan_tasks (next_retry_at);
