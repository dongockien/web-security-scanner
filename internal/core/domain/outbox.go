package domain

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type OutboxEvent struct {
	ID           uuid.UUID       `json:"id" db:"id"`
	Topic        string          `json:"topic" db:"topic"`
	Key          string          `json:"key" db:"key"`
	Payload      json.RawMessage `json:"payload" db:"payload"`
	Status       string          `json:"status" db:"status"` // 'pending', 'published', 'processing', 'failed'
	RetryCount   int             `json:"retry_count" db:"retry_count"`
	ErrorMessage *string         `json:"error_message,omitempty" db:"error_message"`
	NextRetryAt  time.Time       `json:"next_retry_at" db:"next_retry_at"`
	CreatedAt    time.Time       `json:"created_at" db:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at" db:"updated_at"`
	PublishedAt  *time.Time      `json:"published_at" db:"published_at"`
}
