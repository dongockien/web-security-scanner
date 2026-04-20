package domain

import (
	"time"

	"github.com/google/uuid"
)

type ScanJobEvent struct {
	ScanID    uuid.UUID `json:"scan_id"`
	TargetURL string    `json:"target_url"`
	Config    string    `json:"config"`
	CreatedAt time.Time `json:"created_at"`
}
type VulnerabilityEvent struct {
	ScanID    uuid.UUID `json:"scan_id"`
	Type      string    `json:"type"`
	Severity  string    `json:"severity"`
	URL       string    `json:"url"`
	Parameter string    `json:"parameter"`
	Payload   string    `json:"payload"`
	Message   string    `json:"message"`
	Timestamp time.Time `json:"timestamp"`
}
