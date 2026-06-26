package outbox

import (
	"context"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	"go.uber.org/zap"
)

// ==============================================================================
// [TRANSACTIONAL OUTBOX RELAY WORKER]
// ==============================================================================
// Vai trò: Đọc outbox_events từ DB và publish lên Kafka.
// Tách hoàn toàn khỏi business flow — chạy như một goroutine nền độc lập.
//
// Tại sao cần:
//   Nếu publish Kafka trực tiếp trong Engine:
//     DB write OK + Kafka publish FAIL → task stuck "pending" mãi mãi (Dual Write Problem)
//   Với Outbox Pattern:
//     Engine chỉ ghi DB (atomic TX: scan_task + outbox_event)
//     Relay Worker đọc outbox → publish Kafka → mark published
//     Kafka fail → retry với exponential backoff (5s, 10s, 20s... tối đa ~5m)
//
// So sánh với industry:
//   Uber RingPop     → Outbox + relay per-shard
//   Stripe           → "Exactly-once message delivery via outbox"
//   DoorDash         → Transactional Outbox trên mọi order event
//   Shopify          → Job Queue backed by DB outbox
//
// Nhược điểm cần biết:
//   - At-least-once delivery (không phải exactly-once)
//   - Consumer phải idempotent (đã có ClaimTask bảo vệ)
//   - Thêm latency nhỏ (polling interval ~500ms–1s) — chấp nhận được cho DAST scanner
// ==============================================================================

const (
	relayBatchSize    = 50                     // Số events xử lý mỗi batch
	relayPollInterval = 500 * time.Millisecond // Tần suất poll DB
	relayMaxRetries   = 7                      // Sau 7 lần fail → abandon (max ~5m total)
)

// RelayWorker đọc outbox và publish lên Kafka.
type RelayWorker struct {
	repo     repository.ScanRepository
	producer kafka.Producer
	l        *zap.Logger
}

// NewRelayWorker khởi tạo Outbox Relay Worker.
func NewRelayWorker(repo repository.ScanRepository, producer kafka.Producer) *RelayWorker {
	return &RelayWorker{
		repo:     repo,
		producer: producer,
		l:        logger.Named("outbox-relay"),
	}
}

// Run chạy relay loop cho đến khi ctx bị cancel.
// Gọi trong goroutine riêng khi khởi động worker service.
func (w *RelayWorker) Run(ctx context.Context) {
	w.l.Info("🚀 Outbox Relay Worker đã khởi động")
	ticker := time.NewTicker(relayPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			w.l.Info("🛑 Outbox Relay Worker dừng theo context")
			return
		case <-ticker.C:
			w.processBatch(ctx)
			w.cleanupOldEvents(ctx)
			w.cleanupZombieEvents(ctx)
		}
	}
}

// processBatch xử lý 1 batch pending outbox events.
// Dùng transaction-level lock (FOR UPDATE SKIP LOCKED) để tránh duplicate publish
// khi nhiều relay instance chạy song song.
func (w *RelayWorker) processBatch(ctx context.Context) {
	fetchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	events, err := w.repo.FetchPendingOutboxEvents(fetchCtx, relayBatchSize)
	cancel()

	if err != nil {
		w.l.Error("❌ Lỗi fetch outbox events", zap.Error(err))
		return
	}

	if len(events) == 0 {
		return
	}

	w.l.Debug("📬 Relay: Xử lý batch outbox events", zap.Int("count", len(events)))

	for _, event := range events {
		select {
		case <-ctx.Done():
			w.l.Info("🛑 Relay dừng khẩn cấp giữa batch do nhận được tín hiệu tắt")
			return
		default:
		}
		w.publishEvent(ctx, event)
	}
}

// publishEvent thử publish 1 event lên Kafka.
// Nếu thành công → MarkOutboxEventPublished.
// Nếu thất bại → MarkOutboxEventFailed (exponential backoff).
// Nếu vượt quá relayMaxRetries → bỏ qua (tránh "poison pill" chặn queue).
func (w *RelayWorker) publishEvent(ctx context.Context, event domain.OutboxEvent) {
	// Abandon events đã retry quá nhiều để tránh chặn queue
	if event.RetryCount >= relayMaxRetries {
		w.l.Error("💀 Outbox event đã vượt quá số lần retry tối đa, bỏ qua",
			zap.String("event_id", event.ID.String()),
			zap.String("topic", event.Topic),
			zap.Int("retry_count", event.RetryCount))
		// Mark as failed để không tiếp tục retry
		markCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = w.repo.MarkOutboxEventDead(markCtx, event.ID.String(), "RETRY_EXHAUSTED") // Đánh dấu failed vĩnh viễn (Dead Letter)
		cancel()
		return
	}

	kafkaKeyStr := event.Key
	if strings.Contains(kafkaKeyStr, "|") {
		kafkaKeyStr = strings.Split(kafkaKeyStr, "|")[0]
	}

	if err := w.producer.PublishMessageWithKey(event.Topic, kafkaKeyStr, event.Payload); err != nil {
		metrics.OutboxPublishRetriesTotal.Inc()
		w.l.Warn("⚠️ Relay: Kafka publish thất bại, sẽ retry sau",
			zap.String("event_id", event.ID.String()),
			zap.String("topic", event.Topic),
			zap.Int("retry_count", event.RetryCount),
			zap.Error(err))

		markCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = w.repo.MarkOutboxEventFailed(markCtx, event.ID.String())
		cancel()
		return
	}

	// Publish thành công
	markCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	if err := w.repo.MarkOutboxEventPublished(markCtx, event.ID.String()); err != nil {
		// Publish đã OK nhưng mark fail → at-most-once risk nhỏ.
		// Acceptable: event sẽ được retry, Kafka consumer có ClaimTask để dedupe.
		w.l.Warn("⚠️ Relay: Publish OK nhưng mark published fail (sẽ được retry, có ClaimTask bảo vệ)",
			zap.String("event_id", event.ID.String()), zap.Error(err))
	}
	cancel()

	w.l.Debug("✅ Relay: Publish thành công",
		zap.String("topic", event.Topic),
		zap.String("event_id", event.ID.String()))
}

// cleanupOldEvents xóa các sự kiện outbox đã cũ (retention 7 days)
func (w *RelayWorker) cleanupOldEvents(ctx context.Context) {
	// Chỉ clean định kỳ (ví dụ 1% cơ hội chạy mỗi lần poll để giảm tải)
	if time.Now().UnixNano()%100 != 0 {
		return
	}
	w.l.Debug("🧹 Relay: Đang chạy Outbox Cleanup (Retention 7 Days)...")
	err := w.repo.CleanupOldOutboxEvents(ctx, 7)
	if err != nil {
		w.l.Warn("⚠️ Relay: Cleanup outbox_events thất bại", zap.Error(err))
	} else {
		w.l.Debug("✅ Relay: Hoàn tất dọn dẹp outbox_events")
	}
}

// cleanupZombieEvents quét và phục hồi các outbox events bị kẹt ở trạng thái 'processing' quá 5 phút.
// Việc này xử lý vấn đề graceful shutdown bị ngắt giữa chừng, để lại các event 'processing' zombie.
func (w *RelayWorker) cleanupZombieEvents(ctx context.Context) {
	sweepCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	affected, err := w.repo.ResetZombieOutboxEvents(sweepCtx, 5) // 5 phút
	if err != nil {
		w.l.Warn("⚠️ Relay: Lỗi khi quét Zombie Outbox Events", zap.Error(err))
		return
	}
	if affected > 0 {
		w.l.Info("🧟 Relay: Đã phục hồi các Zombie Outbox Events bị kẹt", zap.Int64("count", affected))
	}
}
