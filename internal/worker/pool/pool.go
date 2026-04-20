package pool

import (
	"context"
	"sync"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

// GlobalPool là biến toàn cục dùng chung cho toàn bộ Worker Server
var GlobalPool *WorkerPool

// Job giờ đây mang theo toàn bộ hành trang của riêng nó (Tách biệt ngữ cảnh)
type Job struct {
	ScanID       uuid.UUID
	Endpoint     domain.Endpoint
	Cookies      map[string]string   // Di chuyển từ Pool xuống Job
	SqliRule     *scanner.ScanRule   // Di chuyển từ Pool xuống Job
	XssRule      *scanner.ScanRule   // Di chuyển từ Pool xuống Job
	HeaderRule   *scanner.HeaderRule // Di chuyển từ Pool xuống Job
	SqliTimeRule *scanner.ScanRule
	InfoRule     *scanner.ScanRule
	ResultCh     chan<- Result   // Kênh hứng kết quả của riêng từng phiên quét
	Ctx          context.Context // Context để có thể hủy ngang (Cancel)
	Limiter      *rate.Limiter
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

// InitGlobalPool khởi tạo một lần duy nhất khi chạy Worker
func InitGlobalPool(numWorkers int) {
	if numWorkers <= 0 {
		numWorkers = 10 // Fallback an toàn nếu thiếu config
	}
	GlobalPool = &WorkerPool{
		numWorkers: numWorkers,
		jobCh:      make(chan Job, 10000), // Buffer lớn để chứa job từ nhiều scan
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

	// Bắt lỗi Panic để không làm sập toàn bộ Worker
	defer func() {
		if r := recover(); r != nil {
			logger.Log.Error("CRITICAL: Worker bị Panic (Crash) nhưng đã được cứu sống!", zap.Any("lỗi", r))
		}
	}()

	for job := range p.jobCh {
		var allVulns []domain.Vulnerability

		// Sử dụng Context, Cookie và Rules từ chính Job đó (Không dùng chung)
		// 1. Quét Header trước (Cực nhanh, không ảnh hưởng server)
		headerVulns := scanner.CheckSecurityHeaders(job.Ctx, job.Endpoint.URL, job.ScanID, job.Cookies, job.HeaderRule)
		allVulns = append(allVulns, headerVulns...)

		// 2. Quét XSS tiếp theo (Nhanh, cần server phản hồi bình thường)
		xssVulns := scanner.CheckXSS(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.XssRule, job.Limiter)
		allVulns = append(allVulns, xssVulns...)

		// 3. Quét SQLi cuối cùng (Nặng nề, chứa SLEEP làm treo DB)
		sqliVulns := scanner.CheckSQLInjection(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.SqliRule, job.Limiter)
		allVulns = append(allVulns, sqliVulns...)
		// --- THÊM 2 BƯỚC QUÉT MỚI NÀY (TẬN DỤNG CHÍNH HÀM CŨ) ---
		// 4. Quét Time-based SQLi (Medium)
		if job.SqliTimeRule != nil {
			timeVulns := scanner.CheckSQLInjection(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.SqliTimeRule, job.Limiter)
			allVulns = append(allVulns, timeVulns...)
		}

		// 5. Quét Info Leak (Info)
		if job.InfoRule != nil {
			infoVulns := scanner.CheckSQLInjection(job.Ctx, job.Endpoint, job.ScanID, job.Cookies, job.InfoRule, job.Limiter)
			allVulns = append(allVulns, infoVulns...)
		}
		// Gửi kết quả về kênh của phiên quét đang đợi
		job.ResultCh <- Result{
			Endpoint:        job.Endpoint,
			TargetURL:       job.Endpoint.URL,
			Vulnerabilities: allVulns,
		}
		metrics.WorkerJobsProcessed.Inc()
	}
}

func (p *WorkerPool) AddJob(job Job) {
	p.jobCh <- job
}

func (p *WorkerPool) Stop() {
	close(p.jobCh)
	p.wg.Wait()
}
