package worker

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/worker/orchestrator"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type EndpointConsumerHandler struct {
	orchestrator orchestrator.ScanOrchestrator
	l            *zap.Logger
	workerID     string
	workerCount  int
}

func NewEndpointConsumerHandler(orch orchestrator.ScanOrchestrator, poolSize int) *EndpointConsumerHandler {
	if poolSize <= 0 {
		poolSize = 20
	}

	workerUUID := uuid.New().String()

	return &EndpointConsumerHandler{
		orchestrator: orch,
		l:            logger.Log.With(zap.String("module", "endpoint-worker"), zap.String("worker_id", workerUUID)),
		workerID:     workerUUID,
		workerCount:  poolSize,
	}
}

func (h *EndpointConsumerHandler) Setup(sarama.ConsumerGroupSession) error {
	h.l.Info("Khởi tạo tiến trình xử lý điểm cuối thành công (Endpoint worker initialized)")
	return nil
}

func (h *EndpointConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error {
	return nil
}

func (h *EndpointConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	type JobWrapper struct {
		Msg *sarama.ConsumerMessage
		Job domain.EndpointJobEvent
	}

	jobQueue := make(chan JobWrapper, h.workerCount*2) // Bounded Queue để tạo Backpressure
	var wg sync.WaitGroup

	// [KIẾN TRÚC ENTERPRISE]: Khởi chạy Dedicated Worker Pool
	// Worker Pool tách biệt hoàn toàn khỏi luồng Kafka Ingestion,
	// giúp Kafka Consumer không bao giờ bị khóa (Blocked) bởi Fuzzing logic.
	for i := 0; i < h.workerCount; i++ {
		wg.Add(1)
		go func(workerIndex int) {
			defer wg.Done()
			for wrapper := range jobQueue {
				func() { // Dùng func ẩn danh để đảm bảo recover panic cho từng Job
					defer func() {
						if r := recover(); r != nil {
							h.orchestrator.HandleWorkerPanic(context.Background(), wrapper.Job, r)
						}
					}()

					h.l.Info("🚀 Đang bắt đầu quét Endpoint...",
						zap.String("url", wrapper.Job.Endpoint.URL),
						zap.Int32("partition", wrapper.Msg.Partition),
						zap.Int64("offset", wrapper.Msg.Offset),
						zap.Int("worker_index", workerIndex))

					// [BẢO VỆ WORKER]: Tạo Timeout 15 phút cho mỗi Endpoint.
					// Đảm bảo không có lỗi Socket/Network nào làm treo cứng Worker mãi mãi.
					ctx, cancel := context.WithTimeout(session.Context(), 15*time.Minute)
					defer cancel()

					isCompleted := h.orchestrator.ExecuteEndpointTask(ctx, wrapper.Job, h.workerID)

					if isCompleted {
						session.MarkMessage(wrapper.Msg, "")
					}
				}()
			}
		}(i)
	}

	// [KAFKA INGESTION LOOP]: Vòng lặp này siêu nhẹ, chỉ đọc tin nhắn và đẩy vào internal queue
	for {
		select {
		case message, ok := <-claim.Messages():
			if !ok {
				close(jobQueue)
				wg.Wait()
				return nil
			}

			var job domain.EndpointJobEvent
			if err := json.Unmarshal(message.Value, &job); err != nil {
				h.l.Error("Lỗi giải mã tác vụ điểm cuối", zap.Error(err))
				session.MarkMessage(message, "")
				continue
			}

			// Đẩy Job vào Kênh Kín (Internal Queue).
			// Nếu Kênh Kín đầy, tiến trình Ingestion sẽ tự động bị khựng lại (Natively Backpressure)
			select {
			case jobQueue <- JobWrapper{Msg: message, Job: job}:
			case <-session.Context().Done():
				close(jobQueue)
				wg.Wait()
				return nil
			}

		case <-session.Context().Done():
			close(jobQueue)
			wg.Wait()
			return nil
		}
	}
}
