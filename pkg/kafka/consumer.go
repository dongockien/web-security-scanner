package kafka

import (
	"context"
	"fmt"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

type Consumer interface {
	Start(ctx context.Context, topics []string, handler sarama.ConsumerGroupHandler) error
	Close() error
}

type saramaConsumer struct {
	client sarama.ConsumerGroup
}

func NewConsumer(brokers []string, groupID string) (Consumer, error) {
	config := sarama.NewConfig()
	config.Consumer.Return.Errors = true
	config.Consumer.Offsets.Initial = sarama.OffsetOldest

	client, err := sarama.NewConsumerGroup(brokers, groupID, config)
	if err != nil {
		return nil, fmt.Errorf("lỗi khởi tạo Kafka consumer group: %w", err)
	}
	return &saramaConsumer{client: client}, nil
}

func (c *saramaConsumer) Start(ctx context.Context, topics []string, handler sarama.ConsumerGroupHandler) error {
	for {
		if err := c.client.Consume(ctx, topics, handler); err != nil {
			logger.Log.Error("Lỗi trong quá trình consume", zap.Error(err))
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func (c *saramaConsumer) Close() error {
	return c.client.Close()
}
