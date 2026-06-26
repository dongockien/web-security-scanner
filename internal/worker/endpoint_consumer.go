package worker

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/IBM/sarama"
	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/worker/orchestrator"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type JobWrapper struct {
	Job domain.EndpointJobEvent
}

type EndpointConsumerHandler struct {
	orchestrator orchestrator.ScanOrchestrator
	l            *zap.Logger
	workerID     string
	cfg          *config.Config

	ingressQueue chan JobWrapper
	passiveQueue chan JobWrapper
	fastQueue    chan JobWrapper
	slowQueue    chan JobWrapper
	retryQueue   chan JobWrapper
	wg           sync.WaitGroup
	ctx          context.Context
	cancel       context.CancelFunc
}

func NewEndpointConsumerHandler(orch orchestrator.ScanOrchestrator, cfg *config.Config) *EndpointConsumerHandler {
	workerUUID := uuid.New().String()
	ctx, cancel := context.WithCancel(context.Background())

	return &EndpointConsumerHandler{
		orchestrator: orch,
		l:            logger.Log.With(zap.String("module", "endpoint-worker"), zap.String("worker_id", workerUUID)),
		workerID:     workerUUID,
		cfg:          cfg,
		ingressQueue: make(chan JobWrapper, 5000),
		passiveQueue: make(chan JobWrapper, 1000),
		fastQueue:    make(chan JobWrapper, 500),
		slowQueue:    make(chan JobWrapper, 100),
		retryQueue:   make(chan JobWrapper, 1000),
		ctx:          ctx,
		cancel:       cancel,
	}
}

// -----------------------------------------------------------------------------
// 1. WORKER POOLS (Thực thi)
// -----------------------------------------------------------------------------
func (h *EndpointConsumerHandler) startWorkerPool(queue <-chan JobWrapper, poolSize int, workloadType string) {
	h.l.Debug("Khởi động Worker Pool", zap.String("workload", workloadType), zap.Int("size", poolSize))
	for i := 0; i < poolSize; i++ {
		h.wg.Add(1)
		go func(workerIndex int) {
			defer h.wg.Done()
			for {
				select {
				case <-h.ctx.Done(): // Lắng nghe lệnh Shutdown an toàn
					return
				case wrapper, ok := <-queue:
					if !ok {
						return
					}

					func() {
						defer func() {
							if r := recover(); r != nil {
								h.orchestrator.HandleWorkerPanic(context.Background(), wrapper.Job, "", 0, r)
							}
						}()

						if !wrapper.Job.EnqueuedAt.IsZero() {
							latency := time.Since(wrapper.Job.EnqueuedAt).Seconds()
							metrics.TaskQueueLatencySeconds.WithLabelValues(string(wrapper.Job.WorkloadType)).Observe(latency)
						}

						taskTimeoutStr := h.cfg.TaskTimeout
						if taskTimeoutStr == "" {
							taskTimeoutStr = "30m"
						}
						taskTimeoutDuration, err := time.ParseDuration(taskTimeoutStr)
						if err != nil {
							taskTimeoutDuration = 30 * time.Minute
						}

						ctx, cancel := context.WithTimeout(context.Background(), taskTimeoutDuration)
						defer cancel()

						h.orchestrator.ExecuteEndpointTask(ctx, wrapper.Job, h.workerID)
					}()
				}
			}
		}(i)
	}
}

// -----------------------------------------------------------------------------
// 2. DISPATCHER POOL (Phân luồng thông minh - Non Blocking)
// -----------------------------------------------------------------------------
func (h *EndpointConsumerHandler) startDispatcherPool(poolSize int) {
	h.l.Info("Khởi động Dispatcher Pool", zap.Int("size", poolSize))
	for i := 0; i < poolSize; i++ {
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			for {
				select {
				case <-h.ctx.Done():
					return
				case wrapper, ok := <-h.ingressQueue:
					if !ok {
						return
					}

					var targetQueue chan JobWrapper
					switch wrapper.Job.WorkloadType {
					case domain.PassiveWorkload:
						targetQueue = h.passiveQueue
					case domain.ActiveSlowWorkload:
						targetQueue = h.slowQueue
					default:
						targetQueue = h.fastQueue
					}

					// Route Non-Blocking
					select {
					case targetQueue <- wrapper:
					default:
						select {
						case h.retryQueue <- wrapper:
						default:
							h.l.Warn("Hệ thống bão hòa, Drop task khỏi RAM (Sweeper sẽ cứu)", zap.String("workload", string(wrapper.Job.WorkloadType)))
						}
					}
				}
			}
		}()
	}
}

// -----------------------------------------------------------------------------
// 3. RETRY WORKER POOL (Tối ưu GC Pressure)
// -----------------------------------------------------------------------------
func (h *EndpointConsumerHandler) startRetryWorkerPool(poolSize int) {
	h.l.Info("Khởi động Retry Pool", zap.Int("size", poolSize))
	for i := 0; i < poolSize; i++ {
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			for {
				select {
				case <-h.ctx.Done():
					return
				case wrapper, ok := <-h.retryQueue:
					if !ok {
						return
					}

					// Dùng time.Sleep() kết hợp kiểm tra context để tránh tạo hàng ngàn Timer object
					select {
					case <-h.ctx.Done():
						return
					default:
						time.Sleep(1 * time.Second) // Nghỉ 1s trước khi thử lại
						select {
						case h.ingressQueue <- wrapper:
						default:
							h.l.Warn("Hệ thống quá tải toàn diện, nhường task cho DB Sweeper xử lý")
						}
					}
				}
			}
		}()
	}
}

// -----------------------------------------------------------------------------
// 4. LIFECYCLE MANAGEMENT
// -----------------------------------------------------------------------------
func (h *EndpointConsumerHandler) Start() {
	passivePoolSize := h.cfg.PassivePoolSize
	if passivePoolSize <= 0 {
		passivePoolSize = 10
	}
	activePoolSize := h.cfg.ActivePoolSize
	if activePoolSize <= 0 {
		activePoolSize = 20
	}
	slowPoolSize := 2

	// Dùng nguyên tắc của Netflix/Uber: Cấp số Dispatcher = số Fast worker / 2
	dispatcherPoolSize := activePoolSize / 2
	if dispatcherPoolSize <= 0 {
		dispatcherPoolSize = 2
	}

	h.startWorkerPool(h.passiveQueue, passivePoolSize, "passive")
	h.startWorkerPool(h.fastQueue, activePoolSize, "fast")
	h.startWorkerPool(h.slowQueue, slowPoolSize, "slow")

	h.startDispatcherPool(dispatcherPoolSize)
	h.startRetryWorkerPool(dispatcherPoolSize) // Retry Pool cũng scale tương ứng

	h.l.Info("Mô hình Ingress-Dispatcher-Retry đã kích hoạt", zap.Int("dispatchers", dispatcherPoolSize))
}

// ĐÂY LÀ 3 HÀM BẠN BỊ THIẾU TRƯỚC ĐÓ
func (h *EndpointConsumerHandler) Stop() {
	// Chỉ gọi cancel, KHÔNG close channels để tránh lỗi Panic Shutdown
	h.cancel()
	h.wg.Wait()
}

func (h *EndpointConsumerHandler) Setup(sarama.ConsumerGroupSession) error   { return nil }
func (h *EndpointConsumerHandler) Cleanup(sarama.ConsumerGroupSession) error { return nil }

// -----------------------------------------------------------------------------
// 5. KAFKA INGEST
// -----------------------------------------------------------------------------
func (h *EndpointConsumerHandler) ConsumeClaim(session sarama.ConsumerGroupSession, claim sarama.ConsumerGroupClaim) error {
	for {
		select {
		case message, ok := <-claim.Messages():
			if !ok {
				return nil
			}

			var job domain.EndpointJobEvent
			if err := json.Unmarshal(message.Value, &job); err != nil {
				h.l.Error("Lỗi giải mã", zap.Error(err))
				session.MarkMessage(message, "")
				continue
			}

			select {
			case h.ingressQueue <- JobWrapper{Job: job}:
				// Về mặt Kafka, đây là At-Most-Once (ACK sớm).
				// Về mặt Hệ thống, ta đạt At-Least-Once nhờ DB Sweeper làm Source of Truth.
				session.MarkMessage(message, "")
			case <-session.Context().Done():
				return nil
			case <-h.ctx.Done():
				return nil
			}

		case <-session.Context().Done():
			return nil
		case <-h.ctx.Done():
			return nil
		}
	}
}
