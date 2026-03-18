package engine

import (
	"context"
	"encoding/json"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker/pool"
	"github.com/dongockien/web-security-scanner/pkg/crawler"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type ScanConfig struct {
	Cookies      map[string]string `json:"cookies"`
	ExcludePaths []string          `json:"exclude_paths"`
}

type ScanEngine struct {
	repo repository.ScanRepository
}

func NewScanEngine(repo repository.ScanRepository) *ScanEngine {
	return &ScanEngine{repo: repo}
}

func (e *ScanEngine) Run(ctx context.Context, scanID uuid.UUID, targetURL string, configStr string) error {
	logger.Log.Info("Engine: Bắt đầu xử lý Scan", zap.String("scan_id", scanID.String()))
	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusInProgress)

	var scanCfg ScanConfig
	if configStr != "" && configStr != "{}" {
		if err := json.Unmarshal([]byte(configStr), &scanCfg); err != nil {
			logger.Log.Warn("Engine: Lỗi parse Scan Config, bỏ qua config", zap.Error(err))
		}
	}

	logger.Log.Info("Engine: Đang tiến hành Crawl...", zap.String("target", targetURL))

	// SCALE UP: Nhận mảng Endpoint từ Crawler thay vì mảng chuỗi
	endpoints, err := crawler.RunCrawler(targetURL, 2, scanID.String(), scanCfg.Cookies, scanCfg.ExcludePaths)
	if err != nil {
		logger.Log.Error("Engine: Lỗi Crawler", zap.Error(err))
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
		return err
	}

	totalEndpoints := len(endpoints)
	logger.Log.Info("Engine: Crawl hoàn tất", zap.Int("total_endpoints_found", totalEndpoints))

	if totalEndpoints == 0 {
		_ = e.repo.UpdateScanSummary(ctx, scanID.String(), 0, 0)
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)
		return nil
	}

	sqliRule, err := scanner.LoadRuleFromFile("rules/sqli.json")
	if err != nil {
		sqliRule = &scanner.ScanRule{}
	}

	xssRule, err := scanner.LoadRuleFromFile("rules/xss.json")
	if err != nil {
		xssRule = &scanner.ScanRule{}
	}

	headerRule, err := scanner.LoadHeaderRuleFromFile("rules/headers.json")
	if err != nil {
		headerRule = &scanner.HeaderRule{}
	}

	numWorkers := 10
	if totalEndpoints < numWorkers {
		numWorkers = totalEndpoints
	}

	wp := pool.NewWorkerPool(ctx, numWorkers, totalEndpoints, scanCfg.Cookies, sqliRule, xssRule, headerRule)
	wp.Start()

	go func() {
		// SCALE UP: Truyền nguyên khối Endpoint xuống Worker Pool
		for _, ep := range endpoints {
			wp.AddJob(pool.Job{
				Endpoint: ep,
				ScanID:   scanID,
			})
		}
		wp.Close()
	}()

	var totalVulns int
	for result := range wp.Results() {
		for _, v := range result.Vulnerabilities {
			vulnToSave := v
			err := e.repo.CreateVulnerability(ctx, &vulnToSave)
			if err != nil {
				logger.Log.Error("Engine: Lỗi lưu Database", zap.Error(err))
			} else {
				totalVulns++
			}
		}
	}

	logger.Log.Info("Engine: Hoàn thành quét lỗ hổng", zap.Int("total_vulnerabilities_saved", totalVulns))
	_ = e.repo.UpdateScanSummary(ctx, scanID.String(), totalEndpoints, totalVulns)
	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)
	return nil
}
