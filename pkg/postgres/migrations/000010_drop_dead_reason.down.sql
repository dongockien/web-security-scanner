ALTER TABLE outbox_events ADD COLUMN IF NOT EXISTS dead_reason TEXT;


===== ./pkg/postgres/migrations/000010_drop_dead_reason.down.sql =====
