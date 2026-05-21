package port

import (
	"context"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
)

// EndpointJobQueue defines the contract for a message queue handling EndpointJob events.
// This allows the Orchestrator to requeue tasks without coupling to Kafka.
type EndpointJobQueue interface {
	PublishEndpointJob(ctx context.Context, job domain.EndpointJobEvent) error
}
