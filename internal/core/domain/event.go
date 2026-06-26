package domain

import (
	"time"

	"github.com/google/uuid"
)

const (
	EventVersionLegacy = 1 // Payload sử dụng chuỗi JSON cho Config
	EventVersionV2     = 2 // Payload sử dụng object struct cho Config
)

type ScanJobEvent struct {
	Version   int        `json:"version"`
	ScanID    uuid.UUID  `json:"scan_id"`
	TargetURL string     `json:"target_url"`
	Config    ScanConfig `json:"config"`
	CreatedAt time.Time  `json:"created_at"`
}
type VulnerabilityEvent struct {
	ScanID     uuid.UUID    `json:"scan_id"`
	Category   VulnCategory `json:"category"`
	Variant    VulnVariant  `json:"variant"`
	CWE        string       `json:"cwe"`
	Severity   string       `json:"severity"`
	Confidence float64   `json:"confidence"`
	Context    string    `json:"context"`
	URL        string    `json:"url"`
	Parameter  string    `json:"parameter"`
	Payload    string    `json:"payload"`
	Evidence   string    `json:"evidence"`
	Message    string    `json:"message"`
	Timestamp  time.Time `json:"timestamp"`
}

type WorkloadType string

const (
	PassiveWorkload WorkloadType = "passive"
	ActiveFastWorkload WorkloadType = "active-fast"
	ActiveSlowWorkload WorkloadType = "active-slow"
)

//  EndpointJobEvent đại diện cho một tác vụ quét nhỏ lẻ (Micro-task)
type EndpointJobEvent struct {
	TaskID                uuid.UUID         `json:"task_id,omitempty"`
	ScanID                uuid.UUID         `json:"scan_id"`
	WorkloadType          WorkloadType      `json:"workload_type"` // "passive" hoặc "active"
	Generation            int               `json:"generation"`
	Endpoint              Endpoint          `json:"endpoint"`
	Cookies               map[string]string `json:"cookies"`
	FuzzStrategy          string            `json:"fuzz_strategy"`
	MaxPayloads           int               `json:"max_payloads"`
	DeduplicateHeaders    bool              `json:"deduplicate_headers"`
	HeaderZoneDepth       int               `json:"header_zone_depth"`
	DifferentialThreshold float64           `json:"differential_threshold"`
	RPS                   int               `json:"rate_limit"`
	Timestamp             time.Time         `json:"timestamp"`
	EnqueuedAt            time.Time         `json:"enqueued_at"`
}
