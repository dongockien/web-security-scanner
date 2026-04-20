package worker

import (
	"context"
	"encoding/json"
	"time"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/worker/engine"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

type ScanConsumerHandler struct {
	engine   *engine.ScanEngine
	producer kafka.Producer
}

func NewScanConsumerHandler(eng *engine.ScanEngine, prod kafka.Producer) *ScanConsumerHandler {
	return &ScanConsumerHandler{
		engine:   eng,
		producer: prod,
	}
}

func (h *ScanConsumerHandler) Setup(sarama.ConsumerGroupSession) error {
	logger.Log.Info("Kafka Worker: Đã kết nối session, sẵn sàng nhận Job")
	return nil
}

func (h *ScanConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error {
	logger.Log.Info("Kafka Worker: Tạm ngưng session")
	return nil
}

func (h *ScanConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for message := range claim.Messages() {
		var event domain.ScanJobEvent
		err := json.Unmarshal(message.Value, &event)
		if err != nil {
			logger.Log.Error("Lỗi parse message từ kafka", zap.Error(err))
			session.MarkMessage(message, "")
			continue
		}
		logger.Log.Info("Worker nhận được lệnh quét từ Kafka!", zap.String("scan_id", event.ScanID.String()))
		maxRetries := 3
		var runErr error
		for attempt := 1; attempt <= maxRetries; attempt++ {
			runErr = h.engine.Run(context.Background(), event.ScanID, event.TargetURL, event.Config)
			if runErr == nil {
				break // Thành công thì thoát vòng lặp Retry ngay
			}

			logger.Log.Warn("Engine quét gặp sự cố, chuẩn bị thử lại...",
				zap.Int("lần_thử", attempt),
				zap.Error(runErr),
			)

			// Nghỉ ngơi trước khi thử lại (Exponential Backoff: 2s, 4s, 6s...)
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}

		// NẾU THẤT BẠI CẢ 3 LẦN: Đẩy vào Dead-Letter Queue
		if runErr != nil {
			logger.Log.Error("ĐÃ THẤT BẠI CẢ 3 LẦN. Đẩy Job vào DLQ (scan-jobs-dlq)", zap.String("scan_id", event.ScanID.String()))

			dlqMessage := map[string]interface{}{
				"original_event": event,
				"error_reason":   runErr.Error(),
				"failed_at":      time.Now(),
			}

			_ = h.producer.PublishMessage("scan-jobs-dlq", dlqMessage)
		}

		// Dù thành công hay đã đẩy vào DLQ, ta đều có thể an toàn mark message để nhận Job tiếp theo
		session.MarkMessage(message, "")
	}
	return nil
}
