ALTER TABLE outbox_events DROP COLUMN IF EXISTS updated_at;
ALTER TABLE scans DROP COLUMN IF EXISTS error_message;
DROP INDEX IF EXISTS idx_outbox_events_cleanup;


===== ./pkg/postgres/migrations/000009_add_missing_columns.down.sql =====
