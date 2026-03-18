package worker

import (
	"context"
	"encoding/json"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/worker/engine"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

type ScanConsumerHandler struct {
	engine *engine.ScanEngine
}

func NewScanConsumerHandler(eng *engine.ScanEngine) *ScanConsumerHandler {
	return &ScanConsumerHandler{engine: eng}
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
		err = h.engine.Run(context.Background(), event.ScanID, event.TargetURL, event.Config)
		if err != nil {
			logger.Log.Error("Engine quét gặp sự cố", zap.Error(err))
		}
		session.MarkMessage(message, "")
	}
	return nil
}
