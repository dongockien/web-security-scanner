package publisher

import (
	"context"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/port"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
)

type kafkaVulnerabilityPublisher struct {
	producer kafka.Producer
	topic    string
}

// NewKafkaVulnerabilityPublisher creates a publisher that pushes events to Kafka.
func NewKafkaVulnerabilityPublisher(producer kafka.Producer, topic string) port.VulnerabilityEventPublisher {
	return &kafkaVulnerabilityPublisher{
		producer: producer,
		topic:    topic,
	}
}

func (p *kafkaVulnerabilityPublisher) PublishVulnerabilityDetected(ctx context.Context, event domain.VulnerabilityEvent) error {
	// Send to Kafka. Error handling is passed back to the caller.
	return p.producer.PublishMessage(p.topic, event)
}
