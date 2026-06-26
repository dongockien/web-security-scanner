CREATE UNIQUE INDEX uniq_active_outbox ON outbox_events(key) WHERE status IN ('pending', 'processing');
