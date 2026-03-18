-- Kích hoạt extension để tự động tạo mã UUID
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Bảng quản lý các phiên quét (Scans)
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    target_url TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'pending', -- pending, in_progress, completed, failed
    config JSONB NOT NULL DEFAULT '{}',
    total_urls_crawled INT DEFAULT 0,
    total_vulnerabilities INT DEFAULT 0,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Bảng lưu trữ chi tiết các lỗ hổng tìm thấy (Vulnerabilities)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    scan_id UUID NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    type VARCHAR(100) NOT NULL, -- sqli, xss, missing_header...
    severity VARCHAR(20) NOT NULL, -- critical, high, medium, low
    url TEXT NOT NULL,
    parameter VARCHAR(255),
    payload TEXT,
    evidence TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Đánh index để tăng tốc độ query sau này
CREATE INDEX idx_scans_status ON scans (status);

CREATE INDEX idx_vulnerabilities_scan_id ON vulnerabilities (scan_id);