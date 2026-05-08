package worker

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/worker/engine"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

var ActiveScans sync.Map

type ScanConsumerHandler struct {
	engine   *engine.ScanEngine
	producer kafka.Producer
	l        *zap.Logger
}

func NewScanConsumerHandler(eng *engine.ScanEngine, prod kafka.Producer) *ScanConsumerHandler {
	return &ScanConsumerHandler{
		engine:   eng,
		producer: prod,
		l:        logger.Named("worker"),
	}
}

func (h *ScanConsumerHandler) Setup(sarama.ConsumerGroupSession) error {
	h.l.Info("Kafka Worker: Đã kết nối session, sẵn sàng nhận Job")
	return nil
}

func (h *ScanConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error {
	h.l.Info("Kafka Worker: Tạm ngưng session")
	return nil
}

func (h *ScanConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for message := range claim.Messages() {
		var event domain.ScanJobEvent
		err := json.Unmarshal(message.Value, &event)
		if err != nil {
			h.l.Error("Lỗi parse message từ kafka", zap.Error(err))
			session.MarkMessage(message, "")
			continue
		}
		h.l.Info("Worker nhận được lệnh quét từ Kafka!", zap.String("scan_id", event.ScanID.String()))
		maxRetries := 3
		var runErr error
		for attempt := 1; attempt <= maxRetries; attempt++ {
			scanCtx, cancel := context.WithCancel(context.Background())
			ActiveScans.Store(event.ScanID.String(), cancel)

			runErr = h.engine.Run(scanCtx, event.ScanID, event.TargetURL, event.Config)

			ActiveScans.Delete(event.ScanID.String())
			cancel()

			if runErr == nil {
				break // Thành công thì thoát vòng lặp Retry ngay
			}

			if errors.Is(runErr, context.Canceled) {
				h.l.Warn("Tiến trình thao tác bị huỷ (ABORTED) từ người dùng", zap.String("scan_id", event.ScanID.String()))
				break // Bị Dừng Cố Ý -> Thoát và không retry
			}

			h.l.Warn("Engine quét gặp sự cố, chuẩn bị thử lại...",
				zap.Int("lần_thử", attempt),
				zap.Error(runErr),
			)

			// Nghỉ ngơi trước khi thử lại (Exponential Backoff: 2s, 4s, 6s...)
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}

		// NẾU THẤT BẠI HOẶC BỊ HỦY: Xử lý hậu quả
		if runErr != nil {
			// [FIX]: Nếu là do người dùng bấm nút TERMINATE, tuyệt đối KHÔNG đẩy vào DLQ để tránh rác
			if errors.Is(runErr, context.Canceled) {
				h.l.Info("Job đã bị hủy an toàn, bỏ qua DLQ", zap.String("scan_id", event.ScanID.String()))
			} else {
				// Nếu là lỗi thật sự (Sập server, mất kết nối DB...), mới đẩy vào Dead-Letter Queue
				h.l.Error("ĐÃ THẤT BẠI CẢ 3 LẦN. Đẩy Job vào DLQ (scan-jobs-dlq)", zap.String("scan_id", event.ScanID.String()))

				dlqMessage := map[string]interface{}{
					"original_event": event,
					"error_reason":   runErr.Error(),
					"failed_at":      time.Now(),
				}

				_ = h.producer.PublishMessage("scan-jobs-dlq", dlqMessage)
			}
		}

		// Dù thành công hay đã đẩy vào DLQ, ta đều có thể an toàn mark message để nhận Job tiếp theo
		session.MarkMessage(message, "")
	}
	return nil
}
