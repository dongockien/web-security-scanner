package orchestrator

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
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
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/sync/errgroup"
)

var numericRegex = regexp.MustCompile(`^\d+$`)

var unlockScript = `
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
`

var refreshLockScript = `
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("pexpire", KEYS[1], ARGV[2])
else
    return 0
end
`

type ScanOrchestrator interface {
	ExecuteEndpointTask(ctx context.Context, job domain.EndpointJobEvent, workerID string) bool
	HandleWorkerPanic(ctx context.Context, job domain.EndpointJobEvent, panicReason interface{})
	RequeueJob(ctx context.Context, job domain.EndpointJobEvent)
}

type scanOrchestrator struct {
	repo            repository.ScanRepository
	resultProcessor ResultProcessor
	taskQueue       port.EndpointJobQueue
	executor        executor.ScanExecutor
	cfg             *config.Config
	l               *zap.Logger
}

func NewScanOrchestrator(repo repository.ScanRepository, resultProcessor ResultProcessor, taskQueue port.EndpointJobQueue, cfg *config.Config) ScanOrchestrator {
	exec, _ := executor.NewScanExecutor(cfg)
	return &scanOrchestrator{
		repo:            repo,
		resultProcessor: resultProcessor,
		taskQueue:       taskQueue,
		executor:        exec,
		cfg:             cfg,
		l:               logger.Log.With(zap.String("module", "scan-orchestrator")),
	}
}

func (h *scanOrchestrator) ExecuteEndpointTask(ctx context.Context, job domain.EndpointJobEvent, workerID string) bool {
	var currentLeaseVersion int64
	// ==============================================================================
	// [BẢN VÁ ENTERPRISE - STALE JOB FILTER]: Lọc bỏ các job của phiên quét đã hủy/kết thúc
	statusCtx, cancelStatus := context.WithTimeout(ctx, 3*time.Second)
	status, err := h.repo.GetStatus(statusCtx, job.ScanID.String())
	cancelStatus()
	if err == nil && (status == domain.StatusFailed || status == domain.StatusCompleted || status == domain.StatusAborted) {
		h.l.Debug("Bỏ qua Micro-task do phiên quét đã kết thúc hoặc bị HỦY (Aborted)")
		return true
	}

	// ==============================================================================
	// [BẢN VÁ ORCHESTRATION - CLAIM TASK]: Độc chiếm Task bằng Optimistic Lock
	if job.TaskID != uuid.Nil {
		ctxClaim, cancelClaim := context.WithTimeout(ctx, 3*time.Second)
		task, claimResult, err := h.repo.ClaimTask(ctxClaim, job.TaskID.String(), workerID)
		cancelClaim()
		if err != nil {
			h.l.Error("L?i truy v?n Claim Task", zap.Error(err), zap.String("task_id", job.TaskID.String()))
			return false
		}

		switch claimResult {
		case domain.ClaimAcquired:
			currentLeaseVersion = task.LeaseVersion // Luu l?i lease_version d? d�ng trong heartbeat

			// Giành được task thành công — tiếp tục xử lý bình thường.

		case domain.ClaimAlreadyOwned:
			metrics.FencingConflictsTotal.Inc()
			// Task đang được xử lý bởi worker khác, hoặc đã hoàn thành/thất bại.
			// Đây là trạng thái BÌNH THƯỜNG trong distributed system — không cần cảnh báo.
			h.l.Debug("Task đã có owner, bỏ qua (normal distributed behavior)",
				zap.String("task_id", job.TaskID.String()),
				zap.String("url", job.Endpoint.URL))
			return true // Handled by someone else, we are done

		case domain.ClaimNotFound:
			// [BẤT THƯỜNG] Task có trong Kafka message nhưng KHÔNG tồn tại trong DB.
			// Nguyên nhân có thể: DB write fail trước đó, network inconsistency, hay race condition.
			// Hành động: Log ERROR để dễ debug, nhưng vẫn tiếp tục scan theo best-effort
			// (không block worker vì task này có thể là retried message từ Engine).
			h.l.Error("⚠️ Task không tồn tại trong DB (DB-Kafka inconsistency detected) — tiến hành scan best-effort",
				zap.String("task_id", job.TaskID.String()),
				zap.String("url", job.Endpoint.URL),
				zap.String("scan_id", job.ScanID.String()))
			// Không return — fall through để scan theo best-effort
		}
	}

	terminalKey := fmt.Sprintf("scan:%s:terminal", job.ScanID.String())
	epHash := job.Endpoint.GenerateHash()

	// 1. Kiểm tra Terminal Checkpoint (Đã xử lý xong: completed, failed, dead)
	redisCtx, cancelRedis := context.WithTimeout(ctx, 3*time.Second)
	isDone, err := myredis.Client.SIsMember(redisCtx, terminalKey, epHash).Result()
	cancelRedis()
	if err != nil {
		h.l.Warn("Lỗi truy cập Redis check checkpoint, tiếp tục quét mặc định", zap.Error(err))
	}
	if isDone {
		return true
	}

	// 2. Đánh dấu đang xử lý
	l := h.l.With(zap.String("scan_id", job.ScanID.String()), zap.String("url", job.Endpoint.URL))

	for status == domain.StatusPaused {
		l.Debug("Tạm dừng xử lý do phiên quét bị PAUSE", zap.String("url", job.Endpoint.URL))
		select {
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Second):
			statusCtx2, cancelStatus2 := context.WithTimeout(ctx, 3*time.Second)
			status, _ = h.repo.GetStatus(statusCtx2, job.ScanID.String())
			cancelStatus2()
		}
	}

	if status == domain.StatusFailed || status == domain.StatusCompleted || status == domain.StatusAborted {
		return true
	}

	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	if job.TaskID != uuid.Nil {
		heartbeatCtx, cancelHeartbeat := context.WithCancel(jobCtx)
		defer cancelHeartbeat()

		go func() {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					hbCtx, hbCancel := context.WithTimeout(ctx, 3*time.Second)
					errHb := h.repo.TouchTaskHeartbeat(hbCtx, job.TaskID.String(), workerID, currentLeaseVersion)
					if errHb != nil {
						h.l.Error("Fencing lost lease, ng?t b? fuzzing", zap.Error(errHb))
						cancelHeartbeat()
						cancel() // H?y jobCtx d? fuzzer ng?ng l?i
					}
					hbCancel()
				case <-heartbeatCtx.Done():
					return
				}
			}
		}()
	}

	opts := scanner.ScanOptions{
		Strategy:              job.FuzzStrategy,
		MaxPayloads:           job.MaxPayloads,
		DifferentialThreshold: job.DifferentialThreshold,
		MaxXssSafeCapping:     h.cfg.MaxXssSafeCapping,
		MaxSqliSafeCapping:    h.cfg.MaxSqliSafeCapping,
		MaxSecondaryCapping:   h.cfg.MaxSecondaryCapping,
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

	if h.executor != nil {
		shouldCheck := true
		if job.DeduplicateHeaders {
			u, err := url.Parse(job.Endpoint.URL)
			if err == nil {
				trimmed := strings.Trim(u.Path, "/")
				parts := strings.Split(trimmed, "/")
				zoneParts := []string{}

				depth := job.HeaderZoneDepth
				if depth <= 0 {
					depth = 2
				}

				for _, part := range parts {
					if len(zoneParts) >= depth {
						break
					}
					if part != "" && !numericRegex.MatchString(part) {
						zoneParts = append(zoneParts, part)
					}
				}

				zone := strings.Join(zoneParts, "/")
				if zone == "" {
					zone = "root"
				}

				hostKey := fmt.Sprintf("header_checked:%s:%s/%s", job.ScanID.String(), u.Host, zone)
				isFirstTime, _ := myredis.Client.SetNX(gCtx, hostKey, "1", 24*time.Hour).Result()
				if !isFirstTime {
					shouldCheck = false
				}
			}
		}

		if shouldCheck {
			g.Go(func() error {
				headerVulns := h.executor.CheckHeaders(gCtx, job.Endpoint, job.ScanID, job.Cookies)
				mu.Lock()
				vulnerabilities = append(vulnerabilities, headerVulns...)
				mu.Unlock()
				return nil
			})
		}
	}

	g.Go(func() error {
		infoVulns := h.executor.CheckInfoLeak(gCtx, job.Endpoint, job.ScanID, job.Cookies, limiter, l)
		mu.Lock()
		vulnerabilities = append(vulnerabilities, infoVulns...)
		mu.Unlock()
		return nil
	})

	g.Go(func() error {
		xssVulns := h.executor.CheckXSS(gCtx, job.Endpoint, job.ScanID, job.Cookies, opts, limiter, l)
		mu.Lock()
		vulnerabilities = append(vulnerabilities, xssVulns...)
		mu.Unlock()
		return nil
	})

	var isSqliFound atomic.Bool
	g.Go(func() error {
		sqliVulns := h.executor.CheckSQLi(gCtx, job.Endpoint, job.ScanID, job.Cookies, opts, limiter, l)
		mu.Lock()
		if len(sqliVulns) > 0 {
			vulnerabilities = append(vulnerabilities, sqliVulns...)
			isSqliFound.Store(true)
		}
		mu.Unlock()
		return nil
	})

	// Chờ tất cả goroutines hoàn tất
	if err := g.Wait(); err != nil {
		h.l.Error("Lỗi xuất hiện trong quá trình Fuzzing song song", zap.Error(err), zap.String("url", job.Endpoint.URL))
	}

	if isSqliFound.Load() {
		h.l.Info("Đã phát hiện SQLi qua Error/Boolean, bỏ qua Time-based", zap.String("url", job.Endpoint.URL))
	} else {
		u, err := url.Parse(job.Endpoint.URL)
		if err == nil {
			baseDomain := extractBaseDomain(u.Host)
			lockKey := fmt.Sprintf("lock:target:timebased:%s", baseDomain)
			workerID := uuid.New().String()

			lockCtx, cancelLock := context.WithTimeout(ctx, 2*time.Second)
			acquired, _ := myredis.Client.SetNX(lockCtx, lockKey, workerID, 10*time.Second).Result()
			cancelLock()

			if acquired {
				heartbeatCtx, cancelHeartbeat := context.WithCancel(jobCtx)
				defer cancelHeartbeat()

				go func() {
					ticker := time.NewTicker(3 * time.Second)
					defer ticker.Stop()
					for {
						select {
						case <-ticker.C:
							refreshCtx, cancelRefresh := context.WithTimeout(ctx, 2*time.Second)
							_, _ = myredis.Client.Eval(refreshCtx, refreshLockScript, []string{lockKey}, workerID, 10000).Result()
							cancelRefresh()
						case <-heartbeatCtx.Done():
							return
						}
					}
				}()

				defer func() {
					unlockCtx, cancelUnlock := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancelUnlock()
					_, _ = myredis.Client.Eval(unlockCtx, unlockScript, []string{lockKey}, workerID).Result()
				}()

				sqliTimeVulns := h.executor.CheckSQLiTime(jobCtx, job.Endpoint, job.ScanID, job.Cookies, opts, limiter, l)
				vulnerabilities = append(vulnerabilities, sqliTimeVulns...)
			} else {
				h.l.Warn("Host mục tiêu quá bận quét Time-based, bỏ qua task Time-based của Endpoint này",
					zap.String("host", u.Host),
					zap.String("url", job.Endpoint.URL))

				skipAlert := domain.Vulnerability{
					ID:         uuid.New(),
					ScanID:     job.ScanID,
					Type:       "Scan Activity Deferred/Skipped",
					CWE:        "CWE-1039",
					Severity:   "info",
					Confidence: 1.0,
					Context:    "time_based_sqli: skipped due to target host concurrency lock",
					URL:        job.Endpoint.URL,
					Parameter:  "N/A",
					Payload:    "N/A",
					Evidence:   fmt.Sprintf("Host %s was busy scanning Time-based SQLi from another worker. Skipped this endpoint to prevent DB overload and preserve target safety.", baseDomain),
					CreatedAt:  time.Now(),
				}
				vulnerabilities = append(vulnerabilities, skipAlert)
			}
		}
	}

	var saveErr error
	if len(vulnerabilities) > 0 {
		dbCtx, cancelDB := context.WithTimeout(ctx, 15*time.Second)
		saveErr = h.resultProcessor.ProcessResults(dbCtx, job.ScanID, vulnerabilities)
		cancelDB()
	}

	if jobCtx.Err() != nil {
		h.l.Warn("Tác vụ bị hủy giữa chừng", zap.String("url", job.Endpoint.URL))
		if job.TaskID != uuid.Nil {
			errMsg := fmt.Sprintf("Task cancelled or timed out: %v", jobCtx.Err())
			ctxTimeout, cancelTimeout := context.WithTimeout(context.Background(), 3*time.Second)
			newStatus, _ := h.repo.UpdateTaskStatus(ctxTimeout, job.TaskID.String(), workerID, currentLeaseVersion, "failed", &errMsg)
			cancelTimeout()

			if IsTerminal(newStatus) {
				_ = myredis.Client.SAdd(context.Background(), terminalKey, epHash).Err()
				_ = myredis.Client.Expire(context.Background(), terminalKey, 48*time.Hour).Err()
			} else {
				h.RequeueJob(context.WithoutCancel(ctx), job)
			}
		}
		return false
	}

	if saveErr != nil {
		h.l.Error("Lỗi lưu trữ DB", zap.String("url", job.Endpoint.URL))
		if job.TaskID != uuid.Nil {
			errMsg := fmt.Sprintf("Database save failure: %v", saveErr)
			ctxTimeout, cancelTimeout := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			newStatus, _ := h.repo.UpdateTaskStatus(ctxTimeout, job.TaskID.String(), workerID, currentLeaseVersion, "failed", &errMsg)
			cancelTimeout()

			if IsTerminal(newStatus) {
				_ = myredis.Client.SAdd(context.Background(), terminalKey, epHash).Err()
				_ = myredis.Client.Expire(context.Background(), terminalKey, 48*time.Hour).Err()
			} else {
				h.RequeueJob(context.WithoutCancel(ctx), job)
			}
		}
		return false
	}

	if job.TaskID != uuid.Nil {
		ctxTimeout, cancelTimeout := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		_, _ = h.repo.UpdateTaskStatus(ctxTimeout, job.TaskID.String(), workerID, currentLeaseVersion, "completed", nil)
		cancelTimeout()
	}

	checkpointCtx, cancelCheckpoint := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelCheckpoint()

	if err := myredis.Client.SAdd(checkpointCtx, terminalKey, epHash).Err(); err != nil {
		h.l.Error("Lỗi lưu terminal state vào Redis", zap.Error(err), zap.String("url", job.Endpoint.URL))
	} else {
		_ = myredis.Client.Expire(checkpointCtx, terminalKey, 48*time.Hour).Err()
	}

	h.l.Info("✅ Hoàn tất quét Endpoint",
		zap.String("url", job.Endpoint.URL),
		zap.String("scan_id", job.ScanID.String()))
	return true
}

func (h *scanOrchestrator) HandleWorkerPanic(ctx context.Context, job domain.EndpointJobEvent, panicReason interface{}) {
	h.l.Error("Hoảng loạn (PANIC) trong luồng quét fuzzer!", zap.Any("recover", panicReason))
	if job.TaskID != uuid.Nil {
		errMsg := fmt.Sprintf("Worker panic recovered: %v", panicReason)
		// Dùng context.WithoutCancel để đảm bảo lưu lỗi thành công dù hệ thống đang shutdown
		ctxTimeout, cancelTimeout := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		// Chú ý: HandleWorkerPanic không có leaseVersion và workerID (vì nó chạy defer), nên gọi db logic cũ hoặc phó mặc cho Zombie Reclaimer.
		// Ở đây ta gọi fallback db logic nhưng không bắt buộc phải passing token, ta sẽ rely vào Reclaimer.
		newStatus, _ := h.repo.UpdateTaskStatus(ctxTimeout, job.TaskID.String(), "", 0, "failed", &errMsg)
		cancelTimeout()

		if IsTerminal(newStatus) {
			terminalKey := fmt.Sprintf("scan:%s:terminal", job.ScanID.String())
			epHash := job.Endpoint.GenerateHash()
			_ = myredis.Client.SAdd(context.Background(), terminalKey, epHash).Err()
			_ = myredis.Client.Expire(context.Background(), terminalKey, 48*time.Hour).Err()
		}
	}
}

func (h *scanOrchestrator) RequeueJob(ctx context.Context, job domain.EndpointJobEvent) {
	if job.TaskID != uuid.Nil {
		dedupKey := fmt.Sprintf("requeue:task:%s", job.TaskID.String())
		acquired, _ := myredis.Client.SetNX(ctx, dedupKey, "1", 3*time.Minute).Result()
		if !acquired {
			h.l.Warn("Task đang được requeue trước đó, bỏ qua để chống bão Kafka", zap.String("task_id", job.TaskID.String()))
			return
		}
	}

	ctxTimeout, cancelTimeout := context.WithTimeout(ctx, 3*time.Second)
	task, err := h.repo.GetTask(ctxTimeout, job.TaskID.String())
	cancelTimeout()
	if err != nil {
		h.l.Error("Không thể đọc trạng thái Task để tái phát tán", zap.Error(err), zap.String("task_id", job.TaskID.String()))
		return
	}

	if task.Status == "retrying" || task.Status == "pending" {
		h.l.Info("🛠️ Phát hiện task bị lỗi nhưng được phép retry, sử dụng TaskQueue để tái phát tán...", zap.String("task_id", job.TaskID.String()), zap.Int("attempt", task.RetryCount))

		if err := h.taskQueue.PublishEndpointJob(ctx, job); err != nil {
			h.l.Error("Không thể đẩy sự kiện tái phát tán lên Queue", zap.Error(err))
		}
	}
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
