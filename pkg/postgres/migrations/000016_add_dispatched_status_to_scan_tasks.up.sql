ALTER TABLE scan_tasks DROP CONSTRAINT IF EXISTS scan_tasks_status_check;
ALTER TABLE scan_tasks ADD CONSTRAINT scan_tasks_status_check 
CHECK (status::text = ANY (ARRAY['pending'::character varying, 'dispatched'::character varying, 'leased'::character varying, 'processing'::character varying, 'completed'::character varying, 'failed'::character varying, 'dead'::character varying, 'retrying'::character varying]::text[]));
