package port

import (
	"context"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
)

// VulnerabilityEventPublisher defines the interface for publishing vulnerability detection events.
// This abstraction decouples the orchestrator from specific messaging infrastructure (Kafka, RabbitMQ, Webhooks).
type VulnerabilityEventPublisher interface {
	PublishVulnerabilityDetected(ctx context.Context, event domain.VulnerabilityEvent) error
}
