package executor

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/distributedlock"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"go.uber.org/zap"
)

type ScannerModule interface {
	Name() string
	Workload() domain.WorkloadType
	Run(ctx context.Context, job domain.EndpointJobEvent, opts scanner.ScanOptions, limiter scanner.Limiter, l *zap.Logger) ([]domain.Vulnerability, error)
}

func extractHost(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		return u.Host
	}
	return "unknown_host"
}

// executeDirectly executes the fuzzer function without the flawed Circuit Breaker wrapper.
// In a Web Scanner, timeouts (e.g. Time-based SQLi) and 500 errors are expected indicators of vulnerabilities,
// not signs of target failure. Target protection is managed exclusively by the Redis Rate Limiter.
func executeDirectly(ctx context.Context, moduleName, rawURL string, runFunc func() []domain.Vulnerability) ([]domain.Vulnerability, error) {
	vulns := runFunc()

	if ctx.Err() != nil {
		// Context timeout or canceled (by errgroup or scan timeout)
		return vulns, ctx.Err()
	}

	return vulns, nil
}

// ------------------------------------------------------------------
// InfoLeak Module
type infoLeakModule struct {
	rule *scanner.ScanRule
}

func (m *infoLeakModule) Name() string                  { return "InfoLeak" }
func (m *infoLeakModule) Workload() domain.WorkloadType { return domain.PassiveWorkload }
func (m *infoLeakModule) Run(ctx context.Context, job domain.EndpointJobEvent, opts scanner.ScanOptions, limiter scanner.Limiter, l *zap.Logger) ([]domain.Vulnerability, error) {
	if m.rule == nil {
		return nil, nil
	}
	return executeDirectly(ctx, m.Name(), job.Endpoint.URL, func() []domain.Vulnerability {
		return scanner.CheckInformationDisclosure(ctx, job.Endpoint, job.ScanID, job.Cookies, m.rule, limiter, l)
	})
}

// ------------------------------------------------------------------
// XSS Module
type xssModule struct {
	rule *scanner.ScanRule
}

func (m *xssModule) Name() string                  { return "XSS" }
func (m *xssModule) Workload() domain.WorkloadType { return domain.ActiveFastWorkload }
func (m *xssModule) Run(ctx context.Context, job domain.EndpointJobEvent, opts scanner.ScanOptions, limiter scanner.Limiter, l *zap.Logger) ([]domain.Vulnerability, error) {
	if m.rule == nil {
		return nil, nil
	}
	return executeDirectly(ctx, m.Name(), job.Endpoint.URL, func() []domain.Vulnerability {
		return scanner.CheckXSS(ctx, job.Endpoint, job.ScanID, job.Cookies, m.rule, opts, limiter, l)
	})
}

// ------------------------------------------------------------------
// SQLi Error/Boolean Module
type sqliModule struct {
	rule *scanner.ScanRule
}

func (m *sqliModule) Name() string                  { return "SQLi" }
func (m *sqliModule) Workload() domain.WorkloadType { return domain.ActiveFastWorkload }
func (m *sqliModule) Run(ctx context.Context, job domain.EndpointJobEvent, opts scanner.ScanOptions, limiter scanner.Limiter, l *zap.Logger) ([]domain.Vulnerability, error) {
	if m.rule == nil {
		return nil, nil
	}
	return executeDirectly(ctx, m.Name(), job.Endpoint.URL, func() []domain.Vulnerability {
		return scanner.CheckSQLInjection(ctx, job.Endpoint, job.ScanID, job.Cookies, m.rule, opts, limiter, l)
	})
}

// ------------------------------------------------------------------
// Security Headers Module
type headersModule struct {
	rule *scanner.HeaderRule
}

func (m *headersModule) Name() string                  { return "SecurityHeaders" }
func (m *headersModule) Workload() domain.WorkloadType { return domain.PassiveWorkload }
func (m *headersModule) Run(ctx context.Context, job domain.EndpointJobEvent, opts scanner.ScanOptions, limiter scanner.Limiter, l *zap.Logger) ([]domain.Vulnerability, error) {
	if m.rule == nil {
		return nil, nil
	}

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
				if part != "" && !strings.ContainsAny(part, "0123456789") { // simple numeric check replacement
					zoneParts = append(zoneParts, part)
				}
			}

			zone := strings.Join(zoneParts, "/")
			if zone == "" {
				zone = "root"
			}

			hostKey := fmt.Sprintf("header_checked:%s:%s/%s", job.ScanID.String(), u.Host, zone)
			isFirstTime, _ := myredis.Client.SetNX(ctx, hostKey, "1", 24*time.Hour).Result()
			if !isFirstTime {
				return nil, nil // Bỏ qua
			}
		}
	}

	return executeDirectly(ctx, m.Name(), job.Endpoint.URL, func() []domain.Vulnerability {
		return scanner.CheckSecurityHeaders(ctx, job.Endpoint, job.ScanID, job.Cookies, m.rule)
	})
}

// ------------------------------------------------------------------
type sqliTimeModule struct {
	rule *scanner.ScanRule
}

func (m *sqliTimeModule) Name() string                  { return "SQLiTime" }
func (m *sqliTimeModule) Workload() domain.WorkloadType { return domain.ActiveSlowWorkload }
func (m *sqliTimeModule) Run(ctx context.Context, job domain.EndpointJobEvent, opts scanner.ScanOptions, limiter scanner.Limiter, l *zap.Logger) ([]domain.Vulnerability, error) {
	if m.rule == nil {
		return nil, nil
	}

	u, err := url.Parse(job.Endpoint.URL)
	if err != nil {
		return nil, nil
	}

	// Generate granular lock fingerprint: METHOD:PATH:PARAMS:TYPE
	path := u.Path
	if path == "" {
		path = "/"
	}

	var paramKeys []string
	for k := range job.Endpoint.ParamData {
		paramKeys = append(paramKeys, k)
	}
	sort.Strings(paramKeys)
	paramsStr := strings.Join(paramKeys, ",")

	lockKey := fmt.Sprintf("lock:sqli-time:%s:%s:%s:%s", job.ScanID.String(), job.Endpoint.Method, path, paramsStr)

	lockManager := distributedlock.NewLockManager(myredis.Client)

	lockCtx, cancelLock := context.WithTimeout(ctx, 2*time.Second)
	lease, err := lockManager.Acquire(lockCtx, lockKey, "sqli-time-worker", 60*time.Second)
	cancelLock()

	if err != nil || lease == nil {
		l.Warn("Mục tiêu đang bị giới hạn tải Time-based SQLi, bỏ qua task", zap.String("lock_key", lockKey))
		return nil, nil
	}

	heartbeatCtx, cancelHeartbeat := context.WithCancel(ctx)
	defer cancelHeartbeat()

	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				refreshCtx, cancelRefresh := context.WithTimeout(context.Background(), 2*time.Second)
				_, _ = lockManager.Refresh(refreshCtx, lease, 60*time.Second)
				cancelRefresh()
			case <-heartbeatCtx.Done():
				return
			}
		}
	}()

	defer func() {
		unlockCtx, cancelUnlock := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelUnlock()
		_, _ = lockManager.Release(unlockCtx, lease)
	}()

	return executeDirectly(ctx, m.Name(), job.Endpoint.URL, func() []domain.Vulnerability {
		return scanner.CheckSQLInjection(ctx, job.Endpoint, job.ScanID, job.Cookies, m.rule, opts, limiter, l)
	})
}
