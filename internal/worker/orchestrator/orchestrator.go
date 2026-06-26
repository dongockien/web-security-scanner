package orchestrator

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/port"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker/executor"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/sync/errgroup"
)

//var numericRegex = regexp.MustCompile(`^\d+$`)

var unlockScript = `
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
`

// //var refreshLockScript = `
// if redis.call("get", KEYS[1]) == ARGV[1] then
//     return redis.call("pexpire", KEYS[1], ARGV[2])
// else
//     return 0
// end
// `

type ScanOrchestrator interface {
	ExecuteEndpointTask(ctx context.Context, job domain.EndpointJobEvent, workerID string) bool
	HandleWorkerPanic(ctx context.Context, job domain.EndpointJobEvent, workerID string, leaseVersion int64, panicReason interface{})
	RequeueJob(ctx context.Context, job domain.EndpointJobEvent)
}

type scanOrchestrator struct {
	repo            repository.ScanRepository
	resultProcessor ResultProcessor
	taskQueue       port.EndpointJobQueue
	executor        executor.ScanExecutor
	stateManager    StateManager
	cfg             *config.Config
	l               *zap.Logger
}

func NewScanOrchestrator(repo repository.ScanRepository, resultProcessor ResultProcessor, taskQueue port.EndpointJobQueue, cfg *config.Config) ScanOrchestrator {
	exec, _ := executor.NewScanExecutor(cfg)
	l := logger.Log.With(zap.String("module", "scan-orchestrator"))
	return &scanOrchestrator{
		repo:            repo,
		resultProcessor: resultProcessor,
		taskQueue:       taskQueue,
		executor:        exec,
		stateManager:    NewStateManager(repo, l),
		cfg:             cfg,
		l:               l,
	}
}

func (h *scanOrchestrator) ExecuteEndpointTask(ctx context.Context, job domain.EndpointJobEvent, workerID string) bool {

	if job.ScanID == uuid.Nil || job.Endpoint.URL == "" {
		h.l.Warn("Nhận được tin nhắn rác hoặc không có URL, tiêu hủy ngay lập tức", zap.String("task_id", job.TaskID.String()))
		return true // Trả về true để Consumer đánh dấu là đã xử lý (xóa khỏi queue Kafka)
	}

	var currentLeaseVersion int64

	// [BẢN VÁ ENTERPRISE - PANIC ISOLATION]: Bắt panic tại mức Task với đúng lease version (Chống phá vỡ Fencing)
	defer func() {
		if r := recover(); r != nil {
			h.HandleWorkerPanic(context.Background(), job, workerID, currentLeaseVersion, r)
		}
	}()

	// ==============================================================================
	// [BẢN VÁ ENTERPRISE - STALE JOB FILTER]: Lọc bỏ các job của phiên quét đã hủy/kết thúc
	status, err := h.stateManager.GetScanStatus(ctx, job.ScanID.String())
	if err == nil && (status == domain.StatusFailed || status == domain.StatusCompleted || status == domain.StatusAborted) {
		h.l.Debug("Bỏ qua Micro-task do phiên quét đã kết thúc hoặc bị HỦY (Aborted)")
		return true
	}

	// ==============================================================================
	// [BẢN VÁ ORCHESTRATION - CLAIM TASK]: Độc chiếm Task bằng Optimistic Lock
	if job.TaskID != uuid.Nil {
		task, claimResult, err := h.stateManager.ClaimTask(ctx, job.TaskID.String(), workerID)
		if err != nil {
			h.l.Error("Lỗi truy vấn Claim Task", zap.Error(err), zap.String("task_id", job.TaskID.String()))
			return false
		}

		switch claimResult {
		case domain.ClaimAcquired:
			currentLeaseVersion = task.LeaseVersion // Lưu lại lease_version để dùng trong heartbeat

			h.l.Info("🚀 Đang bắt đầu quét Endpoint...",
				zap.String("url", job.Endpoint.URL),
				zap.String("workload", string(job.WorkloadType)),
				zap.String("task_id", job.TaskID.String()))

			limitKey := fmt.Sprintf("limit:scan:%s:workload:%s", job.ScanID.String(), job.WorkloadType)
			defer myredis.Client.Decr(context.Background(), limitKey)

			// Giành được task thành công — tiếp tục xử lý bình thường.

		case domain.ClaimAlreadyOwned:
			metrics.FencingConflictsTotal.Inc()
			// Task đang được xử lý bởi worker khác, hoặc đã hoàn thành/thất bại.
			h.l.Debug("Task đã có owner, bỏ qua (normal distributed behavior)",
				zap.String("task_id", job.TaskID.String()),
				zap.String("url", job.Endpoint.URL))
			return true // Handled by someone else, we are done

		case domain.ClaimLimitExceeded:
			h.l.Warn("Admission Control: Bị giới hạn tải Redis, bỏ qua để TaskSweeper retry sau",
				zap.String("task_id", job.TaskID.String()),
				zap.String("url", job.Endpoint.URL))
			return true // Let Kafka move on, TaskSweeper will pick up from DB

		case domain.ClaimNotFound:
			h.l.Error("⚠️ Task không tồn tại trong DB (DB-Kafka inconsistency detected) — tiến hành scan best-effort",
				zap.String("task_id", job.TaskID.String()),
				zap.String("url", job.Endpoint.URL),
				zap.String("scan_id", job.ScanID.String()))
		}
	} else {
		// [BẢN VÁ - RACE CONDITION]: Khóa Redis cho Best-effort Mode
		lockKey := fmt.Sprintf("lock:scan:%s:endpoint:%s", job.ScanID.String(), job.Endpoint.GenerateHash())
		lockCtx, cancelLock := context.WithTimeout(ctx, 2*time.Second)
		acquired, _ := myredis.Client.SetNX(lockCtx, lockKey, workerID, 5*time.Minute).Result()
		cancelLock()
		if !acquired {
			h.l.Debug("Task best-effort đang được xử lý bởi worker khác", zap.String("url", job.Endpoint.URL))
			return true
		}
		defer func() {
			_ = myredis.Client.Eval(context.Background(), unlockScript, []string{lockKey}, workerID).Err()
		}()

	}

	// 2. Đánh dấu đang xử lý (Bổ sung Correlation IDs phục vụ Tracing)
	traceID := job.TaskID.String()
	if traceID == uuid.Nil.String() || traceID == "" {
		traceID = uuid.New().String() // Tạo trace_id nếu chưa có
	}

	l := h.l.With(
		zap.String("trace_id", traceID),
		zap.String("scan_id", job.ScanID.String()),
		zap.String("worker_id", workerID),
		zap.String("url", job.Endpoint.URL),
	)

	// Bắt đầu tính giờ cho metric ScanDuration
	timer := prometheus.NewTimer(metrics.ScanDuration.WithLabelValues("endpoint"))
	defer timer.ObserveDuration()
	metrics.WorkerJobsProcessed.Inc()

	for status == domain.StatusPaused {
		l.Debug("Tạm dừng xử lý do phiên quét bị PAUSE", zap.String("url", job.Endpoint.URL))
		select {
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Second):
			status, _ = h.stateManager.GetScanStatus(ctx, job.ScanID.String())
		}
	}

	if status == domain.StatusFailed || status == domain.StatusCompleted || status == domain.StatusAborted {
		return true
	}

	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if job.TaskID != uuid.Nil {
		limitKey := fmt.Sprintf("limit:scan:%s:workload:%s", job.ScanID.String(), job.WorkloadType)
		hbCtx, cancelHeartbeat := h.stateManager.StartHeartbeat(jobCtx, job.TaskID.String(), workerID, currentLeaseVersion, limitKey)
		defer cancelHeartbeat()

		// Map the heartbeat failure back to our jobCtx cancel to stop fuzzing
		go func() {
			<-hbCtx.Done()
			if jobCtx.Err() == nil {
				cancel() // Ngắt fuzzer
			}
		}()
	}

	opts := scanner.ScanOptions{
		Strategy:              job.FuzzStrategy,
		MaxPayloads:           job.MaxPayloads,
		DifferentialThreshold: job.DifferentialThreshold,
		MaxXSSSafeCapping:     h.cfg.MaxXSSSafeCapping,
		MaxQLiSafeCapping:    h.cfg.MaxSQLiSafeCapping,
		MaxSecondaryCapping:   h.cfg.MaxSecondaryCapping,
		MaxConcurrency:        10,
	}

	u, err := url.Parse(job.Endpoint.URL)
	var hostLimiterKey string
	if err == nil {
		baseDomain := extractBaseDomain(u.Host)
		hostLimiterKey = fmt.Sprintf("rate:host:%s://%s", u.Scheme, baseDomain)
	} else {
		hostLimiterKey = fmt.Sprintf("rate:scan:%s", job.ScanID.String())
	}
	limiter := scanner.NewRedisRateLimiter(hostLimiterKey, job.RPS)

	var vulnerabilities []domain.Vulnerability
	var mu sync.Mutex

	// [BẢN VÁ ENTERPRISE]: Áp dụng Structured Concurrency (errgroup) để fuzzing song song (Max Speed)
	g, gCtx := errgroup.WithContext(jobCtx)

	modules := h.executor.GetModules(job.WorkloadType)
	var isSqliFound atomic.Bool

	for _, mod := range modules {
		m := mod
		if job.WorkloadType != "" && job.WorkloadType != m.Workload() {
			continue
		}
		if m.Name() == "SQLiTime" {
			continue // Chạy sau cùng
		}

		g.Go(func() error {
			defer func() {
				if r := recover(); r != nil {
					h.l.Error("Hoảng loạn (PANIC) trong module fuzzer", zap.String("module", m.Name()), zap.Any("recover", r))
				}
			}()

			modCtx, cancelMod := context.WithTimeout(gCtx, 30*time.Minute)
			defer cancelMod()

			vulns, err := m.Run(modCtx, job, opts, limiter, l)
			if err != nil {
				return err
			}

			mu.Lock()
			vulnerabilities = append(vulnerabilities, vulns...)
			if m.Name() == "SQLi" && len(vulns) > 0 {
				isSqliFound.Store(true)
			}
			mu.Unlock()
			return nil
		})
	}

	// Chờ tất cả goroutines hoàn tất
	if err := g.Wait(); err != nil {
		h.l.Error("Lỗi xuất hiện trong quá trình Fuzzing song song", zap.Error(err), zap.String("url", job.Endpoint.URL))
		if job.TaskID != uuid.Nil {
			errMsg := fmt.Sprintf("Circuit breaker or Timeout: %v", err)
			// SỬA "failed" THÀNH "failed_permanent"
			newStatus, _ := h.stateManager.UpdateTaskStatus(context.Background(), job.TaskID.String(), workerID, currentLeaseVersion, "failed_permanent", &errMsg, job.Generation)

			if IsTerminal(newStatus) {
				_, _ = h.repo.CheckAndFinalizeScan(context.Background(), job.ScanID.String())
			} else {
				metrics.TaskRetryTotal.WithLabelValues(string(job.WorkloadType)).Inc()
				h.RequeueJob(context.Background(), job)
			}
		}
		return false
	}

	// Phase 2: Time-based SQLi (Chạy độc lập để tránh lock resource nếu đã tìm thấy lỗi)
	for _, mod := range modules {
		if job.WorkloadType != "" && job.WorkloadType != mod.Workload() {
			continue
		}
		if mod.Name() == "SQLiTime" {
			if isSqliFound.Load() {
				h.l.Info("Đã phát hiện SQLi qua Error/Boolean, bỏ qua Time-based", zap.String("url", job.Endpoint.URL))
				continue
			}

			func() {
				defer func() {
					if r := recover(); r != nil {
						h.l.Error("Hoảng loạn (PANIC) trong module fuzzer", zap.String("module", mod.Name()), zap.Any("recover", r))
					}
				}()
				modCtx, cancelMod := context.WithTimeout(jobCtx, 60*time.Minute)
				defer cancelMod()

				vulns, err := mod.Run(modCtx, job, opts, limiter, l)
				if err != nil {
					h.l.Error("Circuit breaker/Timeout error in Time-based SQLi", zap.Error(err))
					if job.TaskID != uuid.Nil {
						errMsg := fmt.Sprintf("Circuit breaker or Timeout in Time-based SQLi: %v", err)
						// SỬA "failed" THÀNH "failed_permanent"
						newStatus, _ := h.stateManager.UpdateTaskStatus(context.Background(), job.TaskID.String(), workerID, currentLeaseVersion, "failed_permanent", &errMsg, job.Generation)

						if IsTerminal(newStatus) {
							_, _ = h.repo.CheckAndFinalizeScan(context.Background(), job.ScanID.String())
						} else {
							metrics.TaskRetryTotal.WithLabelValues(string(job.WorkloadType)).Inc()
							h.RequeueJob(context.Background(), job)
						}
					}
					return // early return from the anonymous func
				}

				mu.Lock()
				vulnerabilities = append(vulnerabilities, vulns...)
				mu.Unlock()
			}()
		}
	}

	var saveErr error
	if len(vulnerabilities) > 0 {
		timeoutStr := h.cfg.DBTimeout
		if timeoutStr == "" {
			timeoutStr = "15s"
		}
		dbTimeout, err := time.ParseDuration(timeoutStr)
		if err != nil {
			dbTimeout = 15 * time.Second
		}
		// Dùng context.WithoutCancel để đảm bảo lưu DB thành công ngay cả khi Fuzzing bị timeout
		dbCtx, cancelDB := context.WithTimeout(context.Background(), dbTimeout)
		saveErr = h.resultProcessor.ProcessResults(dbCtx, job.ScanID, vulnerabilities, job.Generation)
		cancelDB()
	}

	if jobCtx.Err() != nil {
		h.l.Warn("Tác vụ bị hủy giữa chừng", zap.String("url", job.Endpoint.URL))
		if job.TaskID != uuid.Nil {
			errMsg := fmt.Sprintf("Task cancelled or timed out: %v", jobCtx.Err())
			newStatus, _ := h.stateManager.UpdateTaskStatus(ctx, job.TaskID.String(), workerID, currentLeaseVersion, "failed", &errMsg, job.Generation)

			if IsTerminal(newStatus) {
				_, _ = h.repo.CheckAndFinalizeScan(context.Background(), job.ScanID.String())
			} else {
				metrics.TaskRetryTotal.WithLabelValues(string(job.WorkloadType)).Inc()
				h.RequeueJob(context.Background(), job)
			}
		}
		return false
	}

	if saveErr != nil {
		metrics.DBSaveFailuresTotal.Inc()
		h.l.Error("Lỗi lưu trữ DB", zap.String("url", job.Endpoint.URL))
		if job.TaskID != uuid.Nil {
			errMsg := fmt.Sprintf("Database save failure: %v", saveErr)
			newStatus, _ := h.stateManager.UpdateTaskStatus(context.Background(), job.TaskID.String(), workerID, currentLeaseVersion, "failed", &errMsg, job.Generation)

			if IsTerminal(newStatus) {
				_, _ = h.repo.CheckAndFinalizeScan(context.Background(), job.ScanID.String())
			} else {
				metrics.TaskRetryTotal.WithLabelValues(string(job.WorkloadType)).Inc()
				h.RequeueJob(context.Background(), job)
			}
		}
		return false
	}

	if job.TaskID != uuid.Nil {
		_, _ = h.stateManager.UpdateTaskStatus(context.Background(), job.TaskID.String(), workerID, currentLeaseVersion, "completed", nil, job.Generation)
	}

	_, err = h.repo.CheckAndFinalizeScan(context.Background(), job.ScanID.String())
	if err != nil {
		h.l.Error("Lỗi kiểm tra hoàn tất scan", zap.Error(err), zap.String("url", job.Endpoint.URL))
	}

	h.l.Info("✅ Hoàn tất quét Endpoint",
		zap.String("url", job.Endpoint.URL),
		zap.String("scan_id", job.ScanID.String()))
	return true
}

func (h *scanOrchestrator) HandleWorkerPanic(ctx context.Context, job domain.EndpointJobEvent, workerID string, leaseVersion int64, panicReason interface{}) {
	metrics.WorkerPanicsTotal.Inc()
	h.l.Error("Hoảng loạn (PANIC) trong luồng quét fuzzer!", zap.Any("recover", panicReason))
	if job.TaskID != uuid.Nil {
		errMsg := fmt.Sprintf("Worker panic recovered: %v", panicReason)
		// Dùng context.WithoutCancel để đảm bảo lưu lỗi thành công dù hệ thống đang shutdown
		newStatus, _ := h.stateManager.UpdateTaskStatus(context.Background(), job.TaskID.String(), workerID, leaseVersion, "failed", &errMsg, job.Generation)

		if IsTerminal(newStatus) {
			_, _ = h.repo.CheckAndFinalizeScan(context.Background(), job.ScanID.String())
		}
	}
}

func (h *scanOrchestrator) RequeueJob(ctx context.Context, job domain.EndpointJobEvent) {
	h.l.Info("Task failed but has retries left. Scheduled for background retry by TaskSweeper.", zap.String("task_id", job.TaskID.String()))
}

func extractBaseDomain(host string) string {
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}
	if base, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return base
	}
	return host
}

// IsTerminal xác định trạng thái cuối của vòng đời Task (không thể phục hồi/chạy lại)
func IsTerminal(status string) bool {
	switch status {
	case "completed", "failed", "dead":
		return true
	default:
		return false
	}
}
