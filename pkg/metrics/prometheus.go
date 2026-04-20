package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	TotalScansCreated = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_total_scans_created",
		Help: "Tổng số phiên quét (Scan) đã được khởi tạo",
	})

	TotalVulnerabilitiesFound = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "scanner_vulnerabilities_found_total",
		Help: "Tổng số lỗ hổng bảo mật được phát hiện (phân loại theo mức độ và loại)",
	}, []string{"severity", "type"})

	WorkerJobsProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_worker_jobs_processed_total",
		Help: "Tổng số Endpoint đã được Worker Pool xử lý",
	})

	UrlsCrawledTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_urls_crawled_total",
		Help: "Tổng số URL đã được Crawler bóc tách thành công",
	})

	VulnerabilitiesFoundTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_saved_vulnerabilities_total",
		Help: "Tổng số lỗ hổng bảo mật (Unique) đã được lưu vào Database",
	})
)
