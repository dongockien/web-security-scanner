package standalone

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

var GlobalPool *WorkerPool
var headerChecked sync.Map // [ENTERPRISE FIX]: Trí nhớ của Worker để không quét Header trùng lặp
var numericRegex = regexp.MustCompile(`^\d+$`)

type Job struct {
	ScanID       uuid.UUID
	Endpoint     domain.Endpoint
	Cookies      map[string]string
	SqliRule     *scanner.ScanRule
	XssRule      *scanner.ScanRule
	HeaderRule   *scanner.HeaderRule
	SqliTimeRule *scanner.ScanRule
	InfoRule     *scanner.ScanRule
	ResultCh     chan<- Result
	Ctx          context.Context
	FuzzStrategy       string
	MaxPayloads        int
	HeaderZoneDepth    int
	Limiter            *rate.Limiter
	DeduplicateHeaders    bool
	DifferentialThreshold float64
}

type Result struct {
	Endpoint        domain.Endpoint
	TargetURL       string
	Vulnerabilities []domain.Vulnerability
}

type WorkerPool struct {
	numWorkers int
	jobCh      chan Job
	wg         sync.WaitGroup
}

func InitGlobalPool(numWorkers int) {
	if numWorkers <= 0 {
		numWorkers = 10
	}
	
	if httpclient.GlobalClient.Timeout == 0 {
		httpclient.GlobalClient.Timeout = 15 * time.Second
	}
	GlobalPool = &WorkerPool{
		numWorkers: numWorkers,
		jobCh:      make(chan Job, 10000),
	}
	GlobalPool.start()
}

func (p *WorkerPool) start() {
	for i := 0; i < p.numWorkers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
	logger.Log.Info("Global Worker Pool đã khởi động", zap.Int("workers", p.numWorkers))
}

func (p *WorkerPool) worker() {
	defer p.wg.Done()

	for job := range p.jobCh {
		if job.Ctx.Err() != nil {
			select {
			case job.ResultCh <- Result{Endpoint: job.Endpoint, TargetURL: job.Endpoint.URL}:
			default:
			}
			metrics.WorkerJobsProcessed.Inc()
			continue
		}

		func() {
			defer func() {
				if r := recover(); r != nil {
					logger.Log.Error("Worker: Job bị crash, tự động phục hồi để tránh treo Engine", zap.Any("reason", r), zap.String("url", job.Endpoint.URL))
					select {
					case <-job.Ctx.Done():
					case job.ResultCh <- Result{
						Endpoint:  job.Endpoint,
						TargetURL: job.Endpoint.URL,
					}:
					}
				}
			}()

			var allVulns []domain.Vulnerability

			// 1. Quét Header [PASSIVE SCAN: ONLY ONCE PER HOST OR EVERY PAGE]
			u, err := url.Parse(job.Endpoint.URL)
			if err == nil {
				shouldCheck := true
				if job.DeduplicateHeaders {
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
					
					logger.Log.Debug("Header zone", zap.String("zone", zone), zap.String("url", job.Endpoint.URL))
					
					hostKey := job.ScanID.String() + "_" + u.Host + "/" + zone
					_, alreadyChecked := headerChecked.LoadOrStore(hostKey, true)
					if alreadyChecked {
						shouldCheck = false
					}
				}

				if shouldCheck {
					headerVulns := scanner.CheckSecurityHeaders(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.HeaderRule)
					if len(headerVulns) > 0 {
						logger.Log.Info("Worker: Tìm thấy lỗi Header", zap.String("url", job.Endpoint.URL), zap.Int("count", len(headerVulns)))
						allVulns = append(allVulns, headerVulns...)
					}
				}
			}

			if job.InfoRule != nil {
				infoVulns := scanner.CheckInformationDisclosure(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.InfoRule, job.Limiter, logger.Log.Named("scanner.info"))
				allVulns = append(allVulns, infoVulns...)
			}

			opts := scanner.ScanOptions{
				Strategy:              job.FuzzStrategy,
				MaxPayloads:           job.MaxPayloads,
				DifferentialThreshold: job.DifferentialThreshold,
			}

			xssVulns := scanner.CheckXSS(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.XssRule, opts, job.Limiter, logger.Log.Named("scanner.xss"))
			if len(xssVulns) > 0 {
				logger.Log.Info("Worker: Tìm thấy lỗi XSS", zap.String("url", job.Endpoint.URL), zap.Int("count", len(xssVulns)))
				allVulns = append(allVulns, xssVulns...)
			}

			sqliVulns := scanner.CheckSQLInjection(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.SqliRule, opts, job.Limiter, logger.Log.Named("scanner.sqli"))
			if len(sqliVulns) > 0 {
				logger.Log.Info("Worker: Tìm thấy lỗi SQLi", zap.String("url", job.Endpoint.URL), zap.Int("count", len(sqliVulns)))
				allVulns = append(allVulns, sqliVulns...)
			}

			if job.SqliTimeRule != nil {
				timeVulns := scanner.CheckSQLInjection(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.SqliTimeRule, opts, job.Limiter, logger.Log.Named("scanner.sqli_time"))
				allVulns = append(allVulns, timeVulns...)
			}

			select {
			case <-job.Ctx.Done():
				logger.Log.Debug("Worker: Bỏ qua kết quả do Job đã bị hủy", zap.String("scan_id", job.ScanID.String()))
			case job.ResultCh <- Result{
				Endpoint:        job.Endpoint,
				TargetURL:       job.Endpoint.URL,
				Vulnerabilities: allVulns,
			}:
			}

			metrics.WorkerJobsProcessed.Inc()
		}()
	}
}

func (p *WorkerPool) AddJob(job Job) {
	p.jobCh <- job
}

func (p *WorkerPool) Stop() {
	close(p.jobCh)
	p.wg.Wait()
}

func CleanUpScan(scanID string) {
	headerChecked.Range(func(key, value interface{}) bool {
		keyStr, ok := key.(string)
		if ok && strings.HasPrefix(keyStr, scanID+"_") {
			headerChecked.Delete(key)
		}
		return true
	})
}
