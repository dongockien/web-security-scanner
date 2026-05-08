ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS confidence DOUBLE PRECISION DEFAULT 0.0;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS context TEXT DEFAULT '';

-- Cập nhật index unique để bao gồm cả confidence và context (tùy chọn, nhưng tốt cho việc phân biệt)
DROP INDEX IF EXISTS idx_vulns_unique;
CREATE UNIQUE INDEX idx_vulns_unique ON vulnerabilities (
    scan_id,
    url,
    parameter,
    payload,
    type,
    confidence,
    context
);
