package handler

import (
	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/websocket"
	"go.uber.org/zap"
)

type VulConsumerHandler struct {
	l *zap.Logger
}

func NewVulConsumerHandler() *VulConsumerHandler {
	return &VulConsumerHandler{
		l: logger.Named("kafka"),
	}
}

func (h *VulConsumerHandler) Setup(sarama.ConsumerGroupSession) error   { return nil }
func (h *VulConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error { return nil }

// ConsumeClaim là nơi API Server nhận từng lỗ hổng do Worker báo về qua Kafka
func (h *VulConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	if h.l == nil {
		h.l = logger.Named("kafka")
	}
	for message := range claim.Messages() {
		// Phát tán tin nhắn thuộc các lỗ hổng thu thập được về giao diện người dùng qua WebSocket
		h.l.Debug("Phát tin nhắn tới WebSocket", zap.Int("bytes", len(message.Value)))
		websocket.GlobalHub.Broadcast(message.Value)
		session.MarkMessage(message, "")
	}
	return nil
}
