package kafka

import (
	"encoding/json"
	"fmt"

	"github.com/IBM/sarama"
)

type Producer interface {
	PublishMessage(topic string, message interface{}) error
	Close() error
}

type saramaProducer struct {
	syncProducer sarama.SyncProducer
}

func NewProducer(brokers []string) (Producer, error) {
	config := sarama.NewConfig()
	config.Producer.Return.Successes = true
	config.Producer.RequiredAcks = sarama.WaitForAll
	config.Producer.Retry.Max = 5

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
		Value: sarama.StringEncoder(bytes),
	}
	_, _, err = p.syncProducer.SendMessage(msg)
	return err
}

// ĐOẠN NÀY BỊ THIẾU: Thêm hàm Close để hoàn thiện Interface Producer
func (p *saramaProducer) Close() error {
	return p.syncProducer.Close()
}
