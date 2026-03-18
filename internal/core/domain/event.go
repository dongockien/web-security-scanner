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
