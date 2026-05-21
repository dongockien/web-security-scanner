package queue

import (
	"context"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/port"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
)

type kafkaEndpointJobQueue struct {
	producer kafka.Producer
	topic    string
}

// NewKafkaEndpointJobQueue creates a queue adapter using Kafka to publish endpoint jobs.
func NewKafkaEndpointJobQueue(producer kafka.Producer, topic string) port.EndpointJobQueue {
	return &kafkaEndpointJobQueue{
		producer: producer,
		topic:    topic,
	}
}

// PublishEndpointJob publishes a domain.EndpointJobEvent to the Kafka broker.
func (q *kafkaEndpointJobQueue) PublishEndpointJob(ctx context.Context, job domain.EndpointJobEvent) error {
	// Let the producer library handle JSON marshalling and delivery
	return q.producer.PublishMessage(q.topic, job)
}
