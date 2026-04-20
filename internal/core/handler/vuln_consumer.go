// package handler

// import (
// 	"encoding/json"

// 	"github.com/IBM/sarama"
// 	"github.com/dongockien/web-security-scanner/internal/core/domain"
// 	"github.com/dongockien/web-security-scanner/pkg/logger"
// 	"github.com/dongockien/web-security-scanner/pkg/websocket"
// 	"go.uber.org/zap"
// )

// type VulConsumerHandler struct {
// }

// func (h *VulConsumerHandler) Setup(sarama.ConsumerGroupSession) error {
// 	return nil
// }

// func (h *VulConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error {
// 	return nil
// }

//	func (h *VulConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
//		for message := range claim.Messages() {
//			var event domain.VulnerabilityEvent
//			if err := json.Unmarshal(message.Value, &event); err == nil {
//				bytes, _ := json.Marshal(event)
//				websocket.GlobalHub.Broadcast(bytes)
//				// logger.Log.Info("API Server nhận được cảnh báo lỗi, đã Broadcast qua WebSocket!", zap.String("type", event.Type))
//				logger.Log.Debug("Đã Broadcast cảnh báo", zap.String("type", event.Type), zap.String("severity", event.Severity))
//			}
//			session.MarkMessage(message, "")
//		}
//		return nil
//	}
package handler

import (
	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/websocket"
	"go.uber.org/zap"
)

type VulConsumerHandler struct{}

func (h *VulConsumerHandler) Setup(sarama.ConsumerGroupSession) error   { return nil }
func (h *VulConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error { return nil }

// ConsumeClaim là nơi API Server nhận từng lỗ hổng do Worker báo về qua Kafka
func (h *VulConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for message := range claim.Messages() {
		logger.Log.Debug("API Consumer: Nhận được cảnh báo từ Kafka", zap.ByteString("data", message.Value))

		// 🎯 ĐÂY LÀ ĐIỂM MẤU CHỐT:
		// Ném toàn bộ chuỗi JSON nhận được từ Kafka vào trạm phát sóng WebSocket
		websocket.GlobalHub.Broadcast(message.Value)

		// Đánh dấu đã xử lý xong tin nhắn này
		session.MarkMessage(message, "")
	}
	return nil
}
