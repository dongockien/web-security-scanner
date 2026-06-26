package kafka

import (
	"context"
	"fmt"
	"time"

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

type ConsumerOptions struct {
	MaxProcessingTime time.Duration
	FetchMax          int32
	SessionTimeout    time.Duration
}

func NewConsumer(brokers []string, groupID string, opts *ConsumerOptions) (Consumer, error) {
	config := sarama.NewConfig()
	config.Version = sarama.V3_0_0_0
	
	// [ENTERPRISE CONFIG]: Metadata refresh & Full retrieval
	config.Metadata.RefreshFrequency = 1 * time.Minute
	config.Metadata.Full = true
	
	config.Consumer.Return.Errors = true
	config.Consumer.Offsets.Initial = sarama.OffsetOldest
	
	// 1. Session Timeout
	config.Consumer.Group.Session.Timeout = 45 * time.Second
	if opts != nil && opts.SessionTimeout > 0 {
		config.Consumer.Group.Session.Timeout = opts.SessionTimeout
	}
	
	// 2. Heartbeat Interval
	config.Consumer.Group.Heartbeat.Interval = 10 * time.Second
	// 3. Rebalance Timeout
	config.Consumer.Group.Rebalance.Timeout = 60 * time.Second
	
	// 4. Max Processing Time
	config.Consumer.MaxProcessingTime = 10 * time.Minute
	if opts != nil && opts.MaxProcessingTime > 0 {
		config.Consumer.MaxProcessingTime = opts.MaxProcessingTime
	}

	// Tối ưu hóa việc Fetch dữ liệu
	config.Consumer.Fetch.Default = 1024 * 1024      // 1MB
	config.Consumer.Fetch.Max = 5 * 1024 * 1024      // 5MB
	if opts != nil && opts.FetchMax > 0 {
		config.Consumer.Fetch.Max = opts.FetchMax
	}

	// [BẢN VÁ TỐI ƯU LÂN CHUYỂN]: Chia đều 10 partition cho 4 Worker bằng RoundRobin
	config.Consumer.Group.Rebalance.GroupStrategies = []sarama.BalanceStrategy{sarama.NewBalanceStrategyRoundRobin()}

	client, err := sarama.NewConsumerGroup(brokers, groupID, config)
	if err != nil {
		return nil, fmt.Errorf("lỗi khởi tạo Kafka consumer group: %w", err)
	}

	// [BẢN VÁ CRITICAL DEADLOCK]: Goroutine chạy ngầm liên tục đọc kênh lỗi 
	// để ngăn chặn việc Sarama bị treo cứng khi buffer channel bị đầy.
	go func() {
		for err := range client.Errors() {
			logger.Log.Error("Kafka Consumer Group Internal Error", zap.Error(err))
		}
	}()

	return &saramaConsumer{client: client}, nil
}

func (c *saramaConsumer) Start(ctx context.Context, topics []string, handler sarama.ConsumerGroupHandler) error {
	for {
		// Consume trả về lỗi nếu session bị đóng
		if err := c.client.Consume(ctx, topics, handler); err != nil {
			logger.Log.Error("Lỗi trong quá trình consume, đang thử lại sau 5 giây...", zap.Error(err))
			
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
				continue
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
