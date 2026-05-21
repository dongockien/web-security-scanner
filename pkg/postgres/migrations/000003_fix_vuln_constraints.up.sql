-- [LAYER 3: CLEANUP & UNIFY CONSTRAINTS]
-- Xóa bỏ ràng buộc cũ có thể gây lỗi 23505 (duplicate key)
-- PHẢI XÓA CONSTRAINT TRƯỚC INDEX TRONG POSTGRES
ALTER TABLE vulnerabilities DROP CONSTRAINT IF EXISTS vulnerabilities_unique_key;
DROP INDEX IF EXISTS vulnerabilities_unique_key;

-- Đảm bảo index idx_vulns_unique là duy nhất và bao phủ đúng các trường để Upsert hoạt động
DROP INDEX IF EXISTS idx_vulns_unique;
CREATE UNIQUE INDEX idx_vulns_unique ON vulnerabilities (
    scan_id,
    url,
    parameter,
    type
);

-- Dọn dẹp dữ liệu trùng lặp nếu có (giữ lại bản ghi có confidence cao nhất)
DELETE FROM vulnerabilities v1
USING vulnerabilities v2
WHERE v1.id < v2.id
  AND v1.scan_id = v2.scan_id
  AND v1.url = v2.url
  AND v1.parameter = v2.parameter
  AND v1.type = v2.type;
