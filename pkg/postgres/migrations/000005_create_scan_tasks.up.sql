-- ==============================================================================
-- [QUY CHUẨN ENTERPRISE: TASK-DRIVEN PLATFORM ARCHITECTURE]
-- Bảng điều phối tác vụ quét chi tiết (scan_tasks) với TABLE PARTITIONING
-- Tối ưu hóa Database tránh Table Bloat khi Insert hàng triệu record mỗi ngày.
-- ==============================================================================

CREATE TABLE IF NOT EXISTS scan_tasks (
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
    
    -- Partition Key (created_at) BẮT BUỘC phải nằm trong Primary Key
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- ==============================================================================
-- KHỞI TẠO CÁC PARTITION CHO 3 THÁNG GẦN NHẤT & DEFAULT PARTITION
-- (Hệ thống thực tế sẽ có Cronjob tự động tạo partition mới mỗi tháng)
-- ==============================================================================

CREATE TABLE scan_tasks_y2026m05 PARTITION OF scan_tasks 
    FOR VALUES FROM ('2026-05-01') TO ('2026-06-01');

CREATE TABLE scan_tasks_y2026m06 PARTITION OF scan_tasks 
    FOR VALUES FROM ('2026-06-01') TO ('2026-07-01');
    
CREATE TABLE scan_tasks_y2026m07 PARTITION OF scan_tasks 
    FOR VALUES FROM ('2026-07-01') TO ('2026-08-01');

-- Default partition chứa các record không thuộc khoảng thời gian trên
CREATE TABLE scan_tasks_default PARTITION OF scan_tasks DEFAULT;

-- ==============================================================================
-- CỤM INDEX TỐI ƯU HÓA TRUY VẤN Ở QUY MÔ LỚN
-- Lưu ý: Ở bảng Partition, index cũng phải chứa Partition Key
-- ==============================================================================

CREATE INDEX IF NOT EXISTS idx_scan_tasks_scan_id ON scan_tasks(scan_id);

CREATE INDEX IF NOT EXISTS idx_scan_tasks_status_worker ON scan_tasks(status, assigned_worker);

-- Chống trùng lặp (Idempotent)
CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_tasks_unique_identity 
    ON scan_tasks(scan_id, endpoint_hash, created_at);

CREATE INDEX IF NOT EXISTS idx_scan_tasks_heartbeat 
    ON scan_tasks(status, heartbeat_at) WHERE status = 'processing';
