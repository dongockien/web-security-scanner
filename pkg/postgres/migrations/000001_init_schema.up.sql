-- Kích hoạt extension để tự động tạo mã UUID
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Bảng quản lý người dùng (PHỤC VỤ LOGIN VÀ PHÂN QUYỀN)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    username VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(50) DEFAULT 'user',
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 2. Bảng quản lý các phiên quét (Scans)
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    user_id UUID REFERENCES users (id) ON DELETE SET NULL, -- Liên kết với user đã bấm quét
    target_url TEXT NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'pending',
    config JSONB NOT NULL DEFAULT '{}',
    total_urls_crawled INT DEFAULT 0,
    total_vulnerabilities INT DEFAULT 0,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- 3. Bảng lưu trữ chi tiết các lỗ hổng tìm thấy (Vulnerabilities)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4 (),
    scan_id UUID NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    type VARCHAR(100) NOT NULL,
    cwe VARCHAR(50), -- BỔ SUNG CỘT CWE CHUẨN QUỐC TẾ
    severity VARCHAR(20) NOT NULL,
    url TEXT NOT NULL,
    parameter VARCHAR(255),
    payload TEXT,
    evidence TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- 4. BỘ INDEX TỐI ƯU TỐC ĐỘ (THEO LỜI KHUYÊN REVIEWER)
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON scans (user_id);

CREATE INDEX IF NOT EXISTS idx_scans_status ON scans (status);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_vulns_scan_id ON vulnerabilities (scan_id);

CREATE INDEX IF NOT EXISTS idx_vulns_type ON vulnerabilities(type);

CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities (severity);

-- 5. UNIQUE INDEX: Chống worker lưu trùng 1 lỗi nhiều lần tại cùng 1 vị trí
DROP INDEX IF EXISTS idx_vulns_unique;

CREATE UNIQUE INDEX idx_vulns_unique ON vulnerabilities (
    scan_id,
    url,
    parameter,
    payload,
    type
);