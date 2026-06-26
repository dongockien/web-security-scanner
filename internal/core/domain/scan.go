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

// CanTransition validates if a state transition is allowed in the Scan State Machine.
func CanTransition(from, to ScanStatus) bool {
	if from == to {
		return true // Idempotency
	}
	switch from {
	case StatusPending:
		return to == StatusInProgress || to == StatusAborted || to == StatusFailed
	case StatusInProgress:
		return to == StatusCompleted || to == StatusFailed || to == StatusAborted || to == StatusPaused
	case StatusPaused:
		return to == StatusInProgress || to == StatusAborted || to == StatusFailed || to == StatusPending
	case StatusCompleted, StatusFailed, StatusAborted:
		// Terminal states cannot transition to anything else
		return false
	}
	return false
}

type Scan struct {
	ID               uuid.UUID  `json:"id" db:"id"`
	UserID           *uuid.UUID `json:"user_id,omitempty" db:"user_id"`
	TargetURL        string     `json:"target_url" db:"target_url"`
	Status           ScanStatus `json:"status" db:"status"`
	Config           string     `json:"config" db:"config"`
	TotalURLsCrawled int        `json:"total_urls_crawled" db:"total_urls_crawled"`
	TotalVulnsFound  int        `json:"total_vulnerabilities" db:"total_vulnerabilities"`
	TotalTasks       int        `json:"total_tasks" db:"total_tasks"`
	CompletedTasks   int        `json:"completed_tasks" db:"completed_tasks"`
	Generation       int        `json:"generation" db:"generation"`
	ErrorMessage     *string    `json:"error_message,omitempty" db:"error_message"`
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
	ClaimAcquired      ClaimTaskResult = "acquired"
	ClaimAlreadyOwned  ClaimTaskResult = "already_owned"
	ClaimNotFound      ClaimTaskResult = "not_found"
	ClaimLimitExceeded ClaimTaskResult = "limit_exceeded"
)

const (
	TaskStatusPending = "pending"
	TaskStatusRunning = "running"
	TaskStatusDone = "done"
	TaskStatusFailedRetryable = "failed_retryable"
	TaskStatusFailedPermanent = "failed_permanent"
	TaskStatusCancelled = "cancelled"
)

type ScanTask struct {
	ParentTaskID     *uuid.UUID `db:"parent_task_id" json:"parent_task_id,omitempty"`
	ID               uuid.UUID  `db:"id" json:"id"`
	ScanID           uuid.UUID  `db:"scan_id" json:"scan_id"`
	TaskKey          string     `db:"task_key" json:"task_key"`
	URL              string     `db:"url" json:"url"`
	Method           string     `db:"method" json:"method"`
	Params           string     `db:"params" json:"params"`
	Headers          string     `db:"headers" json:"headers"`
	EndpointHash     string     `db:"endpoint_hash" json:"endpoint_hash"`
	WorkloadType     string     `db:"workload_type" json:"workload_type"`
	Status           string     `db:"status" json:"status"`
	Generation       int        `db:"generation" json:"generation"`
	RetryCount       int        `db:"retry_count" json:"retry_count"`
	MaxRetries       int        `db:"max_retries" json:"max_retries"`
	OriginalPayload  []byte     `db:"original_payload" json:"original_payload"`
	PayloadVersion   string     `db:"payload_version" json:"payload_version"`
	AssignedWorker   *string    `db:"assigned_worker" json:"assigned_worker"`
	LeaseVersion     int64      `db:"lease_version" json:"lease_version"`
	AttemptNo        int        `db:"attempt_no" json:"attempt_no"`
	ErrorMessage     *string    `db:"error_message" json:"error_message"`
	CreatedAt        time.Time  `db:"created_at" json:"created_at"`
	UpdatedAt        time.Time  `db:"updated_at" json:"updated_at"`
	StartedAt        *time.Time `db:"started_at" json:"started_at"`
	FinishedAt       *time.Time `db:"finished_at" json:"finished_at"`
	HeartbeatAt      *time.Time `db:"heartbeat_at" json:"heartbeat_at"`
	NextRetryAt      *time.Time `db:"next_retry_at" json:"next_retry_at"`
	DispatchedAt     *time.Time `db:"dispatched_at" json:"dispatched_at"`
	DeliveryAttempts int        `db:"delivery_attempts" json:"delivery_attempts"`
}

func GenerateTaskKey(scanID string, endpointHash string, workloadType string) string {
	return scanID + ":" + endpointHash + ":" + workloadType
}
