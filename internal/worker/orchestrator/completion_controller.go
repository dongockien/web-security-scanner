package orchestrator

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/distributedlock"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

type debounceEntry struct {
	timer *time.Timer
	gen   uint64
}

type CompletionController struct {
	repo        repository.ScanRepository
	redisClient *redis.Client
	lockManager *distributedlock.LockManager
	producer    kafka.Producer
	l           *zap.Logger

	mu     sync.Mutex
	timers map[string]*debounceEntry
}

func NewCompletionController(repo repository.ScanRepository, redisClient *redis.Client, producer kafka.Producer) *CompletionController {
	return &CompletionController{
		repo:        repo,
		redisClient: redisClient,
		lockManager: distributedlock.NewLockManager(redisClient),
		producer:    producer,
		l:           logger.Named("completion_controller"),
		timers:      make(map[string]*debounceEntry),
	}
}
func (c *CompletionController) Run(ctx context.Context) {
	c.l.Info("Starting Completion Controller")

	// Hybrid Model: Fallback sweep every 30s
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	// Vòng lặp bên ngoài chịu trách nhiệm duy trì kết nối PubSub (Auto-Reconnect)
	for {
		// Kiểm tra Context trước khi (re)connect
		if ctx.Err() != nil {
			c.l.Info("Stopping Completion Controller")
			return
		}

		c.l.Info("Connecting to Redis Pub/Sub channel: channel:scans:dirty")
		pubsub := c.redisClient.Subscribe(ctx, "channel:scans:dirty")
		ch := pubsub.Channel()

		// Vòng lặp bên trong xử lý các sự kiện
		channelClosed := false
		for !channelClosed {
			select {
			case <-ctx.Done():
				c.l.Info("Stopping Completion Controller")
				pubsub.Close()
				return

			case <-ticker.C:
				c.reconcile(ctx)

			case msg, ok := <-ch:
				if !ok {
					c.l.Warn("Redis PubSub channel bị đóng (Connection lost). Chuẩn bị kết nối lại...")
					channelClosed = true // Phá vỡ vòng lặp trong, chuyển ra vòng lặp ngoài để reconnect
					pubsub.Close()
					break
				}
				if msg != nil {
					c.debounceReconcile(ctx, msg.Payload)
				}
			}
		}

		// Ngủ một nhịp ngắn (Backoff) trước khi thử kết nối lại để tránh Spam Redis
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// 	for {
// 		select {
// 		case <-ctx.Done():
// 			c.l.Info("Stopping Completion Controller")
// 			return
// 		case <-ticker.C:
// 			c.reconcile(ctx)
// 		case msg := <-ch:
// 			// Debounce fast-path reconciliation
// 			c.debounceReconcile(ctx, msg.Payload)
// 		}
// 	}
// }

func (c *CompletionController) debounceReconcile(ctx context.Context, scanID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Throttle: If a timer already exists, just return and let it fire.
	// This guarantees that we reconcile at most every 2 seconds during high activity.
	if _, exists := c.timers[scanID]; exists {
		return
	}

	newEntry := &debounceEntry{
		gen: 1,
	}
	newEntry.timer = time.AfterFunc(2*time.Second, func() {
		c.mu.Lock()
		delete(c.timers, scanID)
		c.mu.Unlock()
		c.reconcileScan(ctx, scanID)
	})

	c.timers[scanID] = newEntry
}

func (c *CompletionController) reconcile(ctx context.Context) {
	now := time.Now().UnixMilli()

	// 1. ZRANGEBYSCORE scans:dirty -inf <now>
	opt := &redis.ZRangeBy{
		Min: "-inf",
		Max: strconv.FormatInt(now, 10),
	}
	scans, err := c.redisClient.ZRangeByScore(ctx, "scans:dirty", opt).Result()
	if err != nil {
		c.l.Error("Failed to fetch dirty scans", zap.Error(err))
		return
	}

	for _, scanID := range scans {
		c.reconcileScan(ctx, scanID)
	}
}

func (c *CompletionController) reconcileScan(ctx context.Context, scanID string) {
	// 2. Acquire per-scan leader lease
	lockKey := fmt.Sprintf("lock:reconcile:%s", scanID)
	lease, err := c.lockManager.Acquire(ctx, lockKey, "completion_controller", 5*time.Second)
	if err != nil || lease == nil {
		// Couldn't acquire lock, another controller is reconciling this scan
		return
	}
	defer c.lockManager.Release(context.Background(), lease)

	// 3. Reconcile
	scan, err := c.repo.GetScanByID(ctx, scanID)
	if err != nil {
		c.l.Error("Failed to fetch scan", zap.Error(err), zap.String("scan_id", scanID))
		return
	}

	if scan.Status == domain.StatusCompleted || scan.Status == domain.StatusFailed || scan.Status == domain.StatusAborted {
		// Already terminal, remove from ZSET
		c.redisClient.ZRem(ctx, "scans:dirty", scanID)
		return
	}

	progress, err := c.repo.GetScanProgressAggregated(ctx, scanID)
	if err != nil {
		c.l.Error("Failed to fetch scan progress", zap.Error(err), zap.String("scan_id", scanID))
		return
	}

	if progress.TotalTasks == 0 && scan.TotalTasks > 0 {
		progress.TotalTasks = scan.TotalTasks
	}

	if progress.TotalTasks == 0 {
		failed, _ := c.repo.MarkFailedIfBootstrapTimeout(ctx, scanID)
		if failed {
			c.redisClient.ZRem(ctx, "scans:dirty", scanID)
			c.l.Error("Scan failed due to bootstrap timeout", zap.String("scan_id", scanID))
			return
		}
		// Defer reconciliation
		nextTime := time.Now().Add(2 * time.Second).UnixMilli()
		c.redisClient.ZAdd(ctx, "scans:dirty", redis.Z{Score: float64(nextTime), Member: scanID})
		return
	}

	activeTasks := progress.PendingTasks + progress.ProcessingTasks
	completedTasks := progress.CompletedTasks
	failedTasks := progress.FailedTasks

	// The semantic completion barrier logic
	totalV, _ := c.repo.GetScanVulnerabilitiesCount(ctx, scanID)
	_ = c.repo.UpdateScanSummary(ctx, scanID, progress.TotalTasks, totalV)

	percent := float64(completedTasks+failedTasks) / float64(progress.TotalTasks) * 100
	c.l.Info(fmt.Sprintf("[SCAN_PROGRESS] %d/%d Tasks (%.2f%%) | Active: %d | Failed: %d | ScanID: %s",
		completedTasks+failedTasks, progress.TotalTasks, percent, activeTasks, failedTasks, scanID),
		zap.String("module", "controller"))

	_ = c.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
		ScanID:    scan.ID,
		Category:  "SCAN-PROGRESS",
		Severity:  "info",
		Message:   fmt.Sprintf("%.1f%% (%d/%d Tasks)", percent, completedTasks+failedTasks, progress.TotalTasks),
		Timestamp: time.Now(),
	})

	// 4. Update scan summary, check if completed
	if activeTasks == 0 && (completedTasks+failedTasks) == progress.TotalTasks {
		// Finalize scan
		isFinalized, err := c.repo.CheckAndFinalizeScan(ctx, scanID)
		if err != nil {
			c.l.Error("Failed to finalize scan", zap.Error(err), zap.String("scan_id", scanID))
			return
		}

		if isFinalized {
			c.l.Info("Scan finalized successfully", zap.String("scan_id", scanID))
			c.redisClient.ZRem(ctx, "scans:dirty", scanID)

			finalStatus := domain.StatusCompleted
			if failedTasks > 0 {
				finalStatus = "completed_with_errors"
				_ = c.repo.UpdateStatus(ctx, scanID, finalStatus)
			}

			_ = c.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID:    scan.ID,
				Category:  "SYSTEM-STATUS",
				Severity:  "info",
				Message:   string(finalStatus),
				Timestamp: time.Now(),
			})
		}
	} else {
		// If not completed, debounce next reconcile (add 5 seconds to score)
		nextTime := time.Now().Add(5 * time.Second).UnixMilli()
		c.redisClient.ZAdd(ctx, "scans:dirty", redis.Z{Score: float64(nextTime), Member: scanID})
	}
}
