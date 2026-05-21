-- Không khuyến khích rollback dọn dẹp, nhưng nếu cần thì khôi phục index cơ bản
DROP INDEX IF EXISTS idx_vulns_unique;
CREATE UNIQUE INDEX idx_vulns_unique ON vulnerabilities (scan_id, url, parameter, payload, type);
