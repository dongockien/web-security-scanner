-- Migration 000009: Thêm updated_at vào outbox_events và error_message vào scans

-- outbox_events: thêm updated_at (code Relay Worker query cột này)
ALTER TABLE outbox_events ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();

-- outbox_events: mở rộng status constraint để cho phép 'processing' và 'failed'
ALTER TABLE outbox_events DROP CONSTRAINT IF EXISTS outbox_events_status_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_status_check
    CHECK (status IN ('pending', 'processing', 'published', 'failed', 'dead'));

-- scans: thêm error_message (cleanup phiên quét crash)
ALTER TABLE scans ADD COLUMN IF NOT EXISTS error_message TEXT;

-- Index hỗ trợ CleanupOldOutboxEvents
CREATE INDEX IF NOT EXISTS idx_outbox_events_cleanup ON outbox_events(status, updated_at)
    WHERE status IN ('published', 'dead');


===== ./pkg/postgres/migrations/000009_add_missing_columns.up.sql =====
