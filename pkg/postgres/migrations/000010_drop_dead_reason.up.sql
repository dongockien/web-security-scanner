-- Migration 000010: Xóa cột dead_reason thừa trong outbox_events
-- Cột này được tạo nhầm tên trong migration 008, đã được thay thế bởi error_message
ALTER TABLE outbox_events DROP COLUMN IF EXISTS dead_reason;


===== ./pkg/postgres/migrations/000010_drop_dead_reason.up.sql =====
