package kafka

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/IBM/sarama"
)

type Producer interface {
	PublishMessage(topic string, message interface{}) error
	PublishMessageWithKey(topic, key string, message interface{}) error
	Close() error
}

type saramaProducer struct {
	syncProducer sarama.SyncProducer
}

func NewProducer(brokers []string) (Producer, error) {
	config := sarama.NewConfig()
	config.Version = sarama.V3_0_0_0
	
	// [ENTERPRISE CONFIG]: Metadata refresh
	config.Metadata.RefreshFrequency = 1 * time.Minute
	config.Metadata.Full = true
	
	config.Producer.Return.Successes = true
	config.Producer.RequiredAcks = sarama.WaitForAll
	config.Producer.Retry.Max = 5
	config.Producer.Retry.BackoffFunc = func(retries, maxRetries int) time.Duration {
		base := 100 * time.Millisecond
		delay := base * time.Duration(1<<retries)
		jitter := time.Duration(float64(delay) * 0.2 * (0.5 - float64(time.Now().UnixNano()%1000)/1000.0))
		return delay + jitter
	}
	
	// [ENTERPRISE CONFIG]: Producer Idempotency (EXACTLY ONCE SEMANTICS)
	config.Producer.Idempotent = true
	config.Net.MaxOpenRequests = 1

	producer, err := sarama.NewSyncProducer(brokers, config)
	if err != nil {
		return nil, fmt.Errorf("không thể khởi tạo Kafka producer: %w", err)
	}
	return &saramaProducer{syncProducer: producer}, nil
}

func (p *saramaProducer) PublishMessage(topic string, message interface{}) error {
	bytes, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("lỗi marshal message: %w", err)
	}

	msg := &sarama.ProducerMessage{
		Topic: topic,
		Value: sarama.ByteEncoder(bytes),
	}
	_, _, err = p.syncProducer.SendMessage(msg)
	return err
}

func (p *saramaProducer) PublishMessageWithKey(topic string, key string, message interface{}) error {
	bytes, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("lỗi marshal message: %w", err)
	}

	msg := &sarama.ProducerMessage{
		Topic: topic,
		Key:   sarama.StringEncoder(key),
		Value: sarama.ByteEncoder(bytes),
	}
	_, _, err = p.syncProducer.SendMessage(msg)
	return err
}

func (p *saramaProducer) Close() error {
	return p.syncProducer.Close()
}
