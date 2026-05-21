package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// 1. Metrics cho Scan & Crawler
	TotalScansCreated = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_total_scans_created",
		Help: "Tổng số phiên quét đã khởi tạo",
	})

	UrlsCrawledTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_urls_crawled_total",
		Help: "Tổng số URL đã được Crawler thu thập",
	})

	WorkerJobsProcessed = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_worker_jobs_processed_total",
		Help: "Tổng số công việc (Endpoints) đã được xử lý bởi Worker Pool",
	})

	// 2. Metrics cho Lỗ hổng (Vulnerabilities)
	// Đếm TẤT CẢ mọi phát hiện từ Scanner (bao gồm cả các điểm trùng lặp trên nhiều URL)
	VulnerabilitiesFindingsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_findings_total",
		Help: "Tổng số phát hiện nghi vấn từ Scanner (Bao gồm cả trùng lặp)",
	})

	// Đếm số lỗ hổng DUY NHẤT đã vượt qua bộ lọc và lưu vào Database thành công
	VulnerabilitiesSavedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_saved_vulnerabilities_total",
		Help: "Tổng số lỗ hổng duy nhất đã được lưu vào Database thành công",
	})

	// Phân loại lỗ hổng duy nhất theo mức độ nghiêm trọng để vẽ biểu đồ Donut/Pie
	VulnerabilitiesTotalBySeverity = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "scanner_vulnerabilities_by_severity_total",
		Help: "Phân loại lỗ hổng duy nhất theo Mức độ và Loại",
	}, []string{"severity", "type"})

	// 3. Metrics cho Engine & Reliability (Phase 4)
	FencingConflictsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "dast_fencing_conflicts_total",
		Help: "Tổng số lần Task Claim bị từ chối do lease conflict",
	})

	OutboxPublishRetriesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "dast_outbox_publish_retries_total",
		Help: "Tổng số lần Outbox Worker phải retry publish Kafka",
	})
)

