-- ==============================================================================
-- [DB-ENFORCED IDEMPOTENCY] task_key column + task_dedupe table
-- ==============================================================================
-- Phần 1: Thêm cột task_key vào bảng scan_tasks hiện có.
-- task_key = SHA256(scan_id || endpoint_hash) — deterministic và collision-resistant.
-- Dùng TEXT thay vì BYTEA để dễ đọc và debug trong psql.
-- ==============================================================================

-- Thêm cột task_key vào scan_tasks (partitioned table)
-- Dùng DEFAULT '' để tương thích với rows cũ (không phá vỡ dữ liệu hiện tại)
ALTER TABLE scan_tasks ADD COLUMN IF NOT EXISTS task_key TEXT NOT NULL DEFAULT '';

-- ==============================================================================
-- Phần 2: Bảng task_dedupe (non-partitioned, đơn giản) để enforce uniqueness.
-- ==============================================================================

-- Giải pháp: "Option B — Separate Non-Partitioned Ownership Table"
-- (Theo khuyến nghị của Reviewer #2)
--
-- Vấn đề cần giải quyết:
--   Bảng scan_tasks là PARTITIONED BY RANGE(created_at).
--   PostgreSQL bắt buộc mọi UNIQUE constraint toàn cục phải chứa partition key.
--   Do đó ON CONFLICT (scan_id, endpoint_hash) gây lỗi 42P10.
--
-- Giải pháp:
--   Tạo bảng nhỏ, KHÔNG partitioned, chỉ để enforcing uniqueness.
--   task_key = SHA256(scan_id || endpoint_hash) — deterministic, collision-resistant.
--
-- Pattern này cực phổ biến trong Kafka consumer idempotency và
-- distributed task scheduler (Temporal, Celery, River).
-- ==============================================================================

CREATE TABLE IF NOT EXISTS task_dedupe (
    -- SHA256 hex digest của (scan_id || endpoint_hash)
    -- Đóng vai trò PRIMARY KEY → DB sẽ reject duplicate insert tự động
    task_key    TEXT        NOT NULL PRIMARY KEY,

    -- Lưu scan_id để dễ dàng cleanup khi scan hoàn thành
    scan_id     UUID        NOT NULL,

    -- Thời điểm task được register lần đầu tiên
    created_at  TIMESTAMP   NOT NULL DEFAULT NOW()
);

-- Index để hỗ trợ cleanup theo scan_id khi phiên quét hoàn tất
CREATE INDEX IF NOT EXISTS idx_task_dedupe_scan_id ON task_dedupe(scan_id);

COMMENT ON TABLE task_dedupe IS
    'Bảng nhẹ để enforce DB-level idempotency cho task distribution. '
    'task_key = SHA256(scan_id || endpoint_hash). '
    'Không partitioned để hỗ trợ ON CONFLICT (task_key) DO NOTHING.';
