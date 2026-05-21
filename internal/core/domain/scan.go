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

type ScanProgress struct {
	TotalTasks      int `db:"total_tasks" json:"total_tasks"`
	CompletedTasks  int `db:"completed_tasks" json:"completed_tasks"`
	FailedTasks     int `db:"failed_tasks" json:"failed_tasks"`
	PendingTasks    int `db:"pending_tasks" json:"pending_tasks"`
	ProcessingTasks int `db:"processing_tasks" json:"processing_tasks"`
}

type ClaimTaskResult string

const (
	ClaimAcquired     ClaimTaskResult = "acquired"
	ClaimAlreadyOwned ClaimTaskResult = "already_owned"
	ClaimNotFound     ClaimTaskResult = "not_found"
)

type ScanTask struct {
	ID              uuid.UUID  `db:"id" json:"id"`
	ScanID          uuid.UUID  `db:"scan_id" json:"scan_id"`
	TaskKey         string     `db:"task_key" json:"task_key"`
	URL             string     `db:"url" json:"url"`
	Method          string     `db:"method" json:"method"`
	Params          string     `db:"params" json:"params"`
	Headers         string     `db:"headers" json:"headers"`
	EndpointHash    string     `db:"endpoint_hash" json:"endpoint_hash"`
	Status          string     `db:"status" json:"status"`
	RetryCount      int        `db:"retry_count" json:"retry_count"`
	MaxRetries      int        `db:"max_retries" json:"max_retries"`
	OriginalPayload []byte     `db:"original_payload" json:"original_payload"`
	PayloadVersion  string     `db:"payload_version" json:"payload_version"`
	AssignedWorker  *string    `db:"assigned_worker" json:"assigned_worker"`
	LeaseVersion    int64      `db:"lease_version" json:"lease_version"`
	AttemptNo       int        `db:"attempt_no" json:"attempt_no"`
	ErrorMessage    *string    `db:"error_message" json:"error_message"`
	CreatedAt       time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt       time.Time  `db:"updated_at" json:"updated_at"`
	StartedAt       *time.Time `db:"started_at" json:"started_at"`
	FinishedAt      *time.Time `db:"finished_at" json:"finished_at"`
	HeartbeatAt     *time.Time `db:"heartbeat_at" json:"heartbeat_at"`
}


func GenerateTaskKey(scanID string, endpointHash string) string {
	return scanID + ":" + endpointHash
}
