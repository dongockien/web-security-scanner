ALTER TABLE vulnerabilities DROP COLUMN IF EXISTS confidence;
ALTER TABLE vulnerabilities DROP COLUMN IF EXISTS context;

DROP INDEX IF EXISTS idx_vulns_unique;
CREATE UNIQUE INDEX idx_vulns_unique ON vulnerabilities (
    scan_id,
    url,
    parameter,
    payload,
    type
);
