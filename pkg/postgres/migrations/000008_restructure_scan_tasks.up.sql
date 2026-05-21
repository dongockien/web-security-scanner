-- Giai đoạn 1: Xóa bỏ bảng partition cũ và dedupe table
DROP TABLE IF EXISTS scan_tasks CASCADE;
DROP TABLE IF EXISTS task_dedupe CASCADE;

-- Giai đoạn 2: Tạo lại bảng dạng Single Table (Nguyên khối)
CREATE TABLE scan_tasks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    task_key VARCHAR(255) UNIQUE NOT NULL,

    url TEXT NOT NULL,
    method VARCHAR(10) NOT NULL DEFAULT 'GET',
    params JSONB,
    headers JSONB,
    endpoint_hash VARCHAR(64) NOT NULL,
    
    status VARCHAR(20) NOT NULL DEFAULT 'pending',
    CHECK (status IN ('pending', 'leased', 'processing', 'completed', 'failed', 'dead', 'retrying')),
    
    assigned_worker VARCHAR(255),
    lease_version BIGINT NOT NULL DEFAULT 0,
    heartbeat_at TIMESTAMP,
    
    attempt_no INT NOT NULL DEFAULT 0,
    retry_count INT NOT NULL DEFAULT 0,
    max_retries INT NOT NULL DEFAULT 3,
    error_message TEXT,
    
    original_payload JSONB NOT NULL,
    payload_version INT NOT NULL DEFAULT 1,
    
    started_at TIMESTAMP,
    finished_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- Tạo Index
CREATE INDEX idx_scan_tasks_scan_id ON scan_tasks(scan_id);
CREATE INDEX idx_scan_tasks_status_worker ON scan_tasks(status, assigned_worker);
CREATE INDEX idx_scan_tasks_heartbeat ON scan_tasks(status, heartbeat_at) WHERE status IN ('leased', 'processing');

-- Cập nhật bảng outbox_events
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_status_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_status_check CHECK (status IN ('pending', 'published', 'dead'));
ALTER TABLE outbox_events ADD COLUMN IF NOT EXISTS dead_reason TEXT;
CREATE INDEX IF NOT EXISTS idx_outbox_dead ON outbox_events(status, retry_count) WHERE status = 'dead';
