package worker

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker/engine"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

var ActiveScans sync.Map

type ScanConsumerHandler struct {
	repo     repository.ScanRepository
	engine   *engine.ScanEngine
	producer kafka.Producer
	l        *zap.Logger
}

func NewScanConsumerHandler(repo repository.ScanRepository, eng *engine.ScanEngine, prod kafka.Producer) *ScanConsumerHandler {
	return &ScanConsumerHandler{
		repo:     repo,
		engine:   eng,
		producer: prod,
		l:        logger.Named("worker"),
	}
}

func (h *ScanConsumerHandler) Setup(sarama.ConsumerGroupSession) error {
	h.l.Info("Kết nối Kafka thành công, sẵn sàng nhận tín hiệu quét (Kafka session connected)")
	return nil
}

func (h *ScanConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error {
	h.l.Info("Tạm ngưng phiên kết nối Kafka (Kafka session suspended)")
	return nil
}

func (h *ScanConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for message := range claim.Messages() {

		// ==============================================================================
		// [TYPE-SAFE DECODING]: Bỏ toàn bộ logic V1/V2 rườm rà.
		// Dịch thẳng vào struct chuẩn. Bất kỳ tin nhắn "rác" nào từ bản cũ sẽ bị vứt bỏ.
		// ==============================================================================
		var event domain.ScanJobEvent
		if err := json.Unmarshal(message.Value, &event); err != nil {
			h.l.Warn("Bỏ qua tin nhắn Kafka rác/phiên bản cũ (Malformed or Legacy Event)", zap.Error(err))
			session.MarkMessage(message, "")
			continue
		}

		// ==============================================================================
		// [CHUẨN ENTERPRISE - MACRO-TASK FILTER]: Lọc lệnh rác dựa vào Database
		// ==============================================================================
		status, err := h.repo.GetStatus(session.Context(), event.ScanID.String())

		// Nếu phiên quét đã bị HỦY, LỖI, hoặc HOÀN THÀNH từ trước -> Không bao giờ chạy lại
		if err == nil && (status == domain.StatusCompleted || status == domain.StatusFailed || status == domain.StatusAborted) {
			session.MarkMessage(message, "")
			continue
		}

		h.l.Info("Tiếp nhận tín hiệu quét mới", zap.String("scan_id", event.ScanID.String()))

		// ==============================================================================
		// [RESILIENCE LOOP]: Vòng lặp sinh tồn chống Rebalance
		// ==============================================================================
		maxRetries := 3
		var runErr error
		for attempt := 1; attempt <= maxRetries; attempt++ {
			scanCtx, cancel := context.WithCancel(session.Context())
			ActiveScans.Store(event.ScanID.String(), cancel)

			// [GỌI ENGINE CHUẨN]: Chỉ truyền scanCtx, ScanID và Config Struct
			runErr = h.engine.Run(scanCtx, event.ScanID, event.Config)

			ActiveScans.Delete(event.ScanID.String())
			cancel()

			if runErr == nil {
				h.l.Info("Phiên quét hoàn tất thành công", zap.String("scan_id", event.ScanID.String()))
				break
			}

			// THẮT NÚT CHIẾN THUẬT: Xử lý khi bị ngắt bởi Rebalance hoặc Shutdown
			if errors.Is(runErr, context.Canceled) {
				if session.Context().Err() != nil {
					h.l.Warn("Tạm dừng điều phối do tái cân bằng Kafka (Rebalance)")
					return nil // Thoát để Sarama re-join group, tin chưa Mark sẽ quay lại
				} else {
					h.l.Warn("Phiên quét bị người dùng dừng lại (Aborted)")
					break
				}
			}

			h.l.Warn("Lỗi thực thi quét, đang thử lại...", zap.Int("attempt", attempt), zap.Error(runErr))
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}

		// ==============================================================================
		// [HẬU KIỂM & DEAD-LETTER QUEUE]
		// ==============================================================================
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			h.l.Error("Vượt quá số lần thử lại, chuyển tác vụ vào hàng đợi lỗi (DLQ)", zap.String("scan_id", event.ScanID.String()))
			dlqMessage := map[string]interface{}{
				"original_event": event,
				"error_reason":   runErr.Error(),
				"failed_at":      time.Now(),
			}
			_ = h.producer.PublishMessage("scan-jobs-dlq", dlqMessage)
		}

		// Chỉ mark message nếu KHÔNG PHẢI do Kafka ngắt (Rebalance/Shutdown)
		if session.Context().Err() == nil {
			session.MarkMessage(message, "")
		}
	}
	return nil
}
