package domain

import (
	"time"

	"github.com/google/uuid"
)

type ScanStatus string

const (
	StatusPending    ScanStatus = "pending"
	StatusInProgress ScanStatus = "in_progress"
	StatusCompleted  ScanStatus = "completed"
	StatusFailed     ScanStatus = "failed"
	StatusAborted    ScanStatus = "aborted"
	StatusPaused     ScanStatus = "paused"
)


type Scan struct {
	ID               uuid.UUID  `json:"id" db:"id"`
	UserID           *uuid.UUID `json:"user_id,omitempty" db:"user_id"` 
	TargetURL        string     `json:"target_url" db:"target_url"`
	Status           ScanStatus `json:"status" db:"status"`
	Config           string     `json:"config" db:"config"` 
	TotalURLsCrawled int        `json:"total_urls_crawled" db:"total_urls_crawled"`
	TotalVulnsFound  int        `json:"total_vulnerabilities" db:"total_vulnerabilities"`
	StartedAt        *time.Time `json:"started_at,omitempty" db:"started_at"`
	CompletedAt      *time.Time `json:"completed_at,omitempty" db:"completed_at"`
	CreatedAt        time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at" db:"updated_at"`
}
