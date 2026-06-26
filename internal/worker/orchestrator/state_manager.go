package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"go.uber.org/zap"
)

// StateManager chịu trách nhiệm quản lý vòng đời của task trên database (claim, heartbeat, completion).
type StateManager interface {
	GetScanStatus(ctx context.Context, scanID string) (domain.ScanStatus, error)
	ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error)
	StartHeartbeat(ctx context.Context, taskID string, workerID string, leaseVersion int64, limitKey string) (context.Context, context.CancelFunc)
	UpdateTaskStatus(ctx context.Context, taskID string, workerID string, leaseVersion int64, status string, errMsg *string, generation int) (string, error)
}

type stateManager struct {
	repo repository.ScanRepository
	l    *zap.Logger
}

func NewStateManager(repo repository.ScanRepository, l *zap.Logger) StateManager {
	return &stateManager{
		repo: repo,
		l:    l.With(zap.String("component", "state-manager")),
	}
}

func (s *stateManager) GetScanStatus(ctx context.Context, scanID string) (domain.ScanStatus, error) {
	statusCtx, cancelStatus := context.WithTimeout(ctx, 3*time.Second)
	defer cancelStatus()
	return s.repo.GetStatus(statusCtx, scanID)
}

func (s *stateManager) ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error) {
	ctxClaim, cancelClaim := context.WithTimeout(ctx, 10*time.Second)
	defer cancelClaim()
	return s.repo.ClaimTask(ctxClaim, taskID, workerID)
}

// StartHeartbeat bắt đầu một goroutine ngầm để gửi heartbeat duy trì quyền sở hữu task.
// Trả về context heartbeat để fuzzer có thể bị ngắt nếu mất quyền sở hữu.
func (s *stateManager) StartHeartbeat(parentCtx context.Context, taskID string, workerID string, leaseVersion int64, limitKey string) (context.Context, context.CancelFunc) {
	heartbeatCtx, cancelHeartbeat := context.WithCancel(parentCtx)

	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		consecutiveFailures := 0

		for {
			select {
			case <-ticker.C:
				hbCtx, hbCancel := context.WithTimeout(context.Background(), 1*time.Second)
				startHb := time.Now()
				errHb := s.repo.TouchTaskHeartbeat(hbCtx, taskID, workerID, leaseVersion)
				var redisErr error
				if limitKey != "" {
					redisErr = myredis.Client.Expire(hbCtx, limitKey, 5*time.Minute).Err()
				}
				metrics.HeartbeatLatencySeconds.Observe(time.Since(startHb).Seconds())
				hbCancel()
				
				if errHb != nil || redisErr != nil {
					if errHb != nil && errHb.Error() == fmt.Sprintf("fencing error: lease lost for task %s", taskID) {
						metrics.HeartbeatFailuresTotal.Inc()
						metrics.LeaseRenewFailuresTotal.Inc()
						s.l.Error("Fencing lost lease (lease ownership lost), ngắt bỏ fuzzing", zap.Error(errHb), zap.String("task_id", taskID))
						cancelHeartbeat() // Ngắt context báo hiệu cho worker dừng lại
						return
					}
					
					consecutiveFailures++
					s.l.Warn("Heartbeat/TTL update failed (transient)", zap.Error(errHb), zap.NamedError("redis_err", redisErr), zap.String("task_id", taskID), zap.Int("failures", consecutiveFailures))
					if consecutiveFailures >= 3 {
						metrics.HeartbeatFailuresTotal.Inc()
						s.l.Error("Heartbeat/TTL update failed 3 times consecutively, ngắt bỏ fuzzing", zap.String("task_id", taskID))
						cancelHeartbeat()
						return
					}
				} else {
					consecutiveFailures = 0 // Reset on success
				}
			case <-heartbeatCtx.Done():
				return
			}
		}
	}()

	return heartbeatCtx, cancelHeartbeat
}

func (s *stateManager) UpdateTaskStatus(ctx context.Context, taskID string, workerID string, leaseVersion int64, status string, errMsg *string, generation int) (string, error) {
	ctxTimeout, cancelTimeout := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelTimeout()
	return s.repo.UpdateTaskStatus(ctxTimeout, taskID, workerID, leaseVersion, status, errMsg, generation)
}
