package pool

import (
	"context"
	"sync"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/google/uuid"
)

// SCALE UP: Nâng cấp Job để chứa toàn bộ cấu trúc Attack Surface (URL, Method, Params)
type Job struct {
	Endpoint domain.Endpoint
	ScanID   uuid.UUID
}

type Result struct {
	TargetURL       string
	Vulnerabilities []domain.Vulnerability
}

type WorkerPool struct {
	ctx        context.Context
	numWorkers int
	jobCh      chan Job
	resultCh   chan Result
	wg         sync.WaitGroup
	cookies    map[string]string
	sqliRule   *scanner.ScanRule
	xssRule    *scanner.ScanRule
	headerRule *scanner.HeaderRule
}

func NewWorkerPool(
	ctx context.Context,
	numWorkers int,
	totalJobs int,
	cookies map[string]string,
	sqliRule *scanner.ScanRule,
	xssRule *scanner.ScanRule,
	headerRule *scanner.HeaderRule,
) *WorkerPool {
	return &WorkerPool{
		ctx:        ctx,
		numWorkers: numWorkers,
		jobCh:      make(chan Job, totalJobs),
		resultCh:   make(chan Result, totalJobs),
		cookies:    cookies,
		sqliRule:   sqliRule,
		xssRule:    xssRule,
		headerRule: headerRule,
	}
}

func (p *WorkerPool) Start() {
	for i := 0; i < p.numWorkers; i++ {
		p.wg.Add(1)
		go p.worker()
	}
}
func (p *WorkerPool) worker() {
	defer p.wg.Done()

	for job := range p.jobCh {
		var allVulns []domain.Vulnerability

		// ĐÃ NÂNG CẤP: Truyền nguyên cấu trúc Endpoint (URL, Method, Params) vào Scanner
		sqliVulns := scanner.CheckSQLInjection(p.ctx, job.Endpoint, job.ScanID, p.cookies, p.sqliRule)
		allVulns = append(allVulns, sqliVulns...)

		// Header Scanner không cần Fuzzing tham số, chỉ cần URL gốc
		headerVulns := scanner.CheckSecurityHeaders(p.ctx, job.Endpoint.URL, job.ScanID, p.cookies, p.headerRule)
		allVulns = append(allVulns, headerVulns...)

		xssVulns := scanner.CheckXSS(p.ctx, job.Endpoint, job.ScanID, p.cookies, p.xssRule)
		allVulns = append(allVulns, xssVulns...)

		p.resultCh <- Result{
			TargetURL:       job.Endpoint.URL,
			Vulnerabilities: allVulns,
		}
	}
}

func (p *WorkerPool) AddJob(job Job) {
	p.jobCh <- job
}

func (p *WorkerPool) Close() {
	close(p.jobCh)
	p.wg.Wait()
	close(p.resultCh)
}

func (p *WorkerPool) Results() <-chan Result {
	return p.resultCh
}
