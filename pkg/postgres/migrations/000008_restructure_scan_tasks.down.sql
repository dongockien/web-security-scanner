-- Khôi phục cấu trúc cũ (Partitioned)
DROP TABLE IF EXISTS scan_tasks CASCADE;

CREATE TABLE scan_tasks (
    id UUID DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    
    url TEXT NOT NULL,
    method VARCHAR(10) NOT NULL DEFAULT 'GET',
    params JSONB,                   
    headers JSONB,                  
    endpoint_hash VARCHAR(64) NOT NULL,
    
    status VARCHAR(20) NOT NULL DEFAULT 'pending', 
    
    assigned_worker VARCHAR(255),    
    heartbeat_at TIMESTAMP,          
    
    retry_count INT NOT NULL DEFAULT 0,
    max_retries INT NOT NULL DEFAULT 3,
    error_message TEXT,             
    
    started_at TIMESTAMP,
    finished_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
    
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

CREATE TABLE scan_tasks_default PARTITION OF scan_tasks DEFAULT;

ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_status_check;
ALTER TABLE outbox_events DROP COLUMN IF EXISTS dead_reason;
DROP INDEX IF EXISTS idx_outbox_dead;
