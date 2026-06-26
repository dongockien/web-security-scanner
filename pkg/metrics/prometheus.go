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

	// 4. Metrics Observability (Phase 2A & 2B)
	DBSaveFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_db_save_failures_total",
		Help: "Tổng số lần lưu trạng thái vào DB thất bại",
	})

	TaskRetryTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "scanner_task_retry_total",
		Help: "Tổng số lần retry task do lỗi",
	}, []string{"workload"})

	ScanDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "scanner_task_duration_seconds",
		Help:    "Thời gian hoàn thành một task scan",
		Buckets: prometheus.DefBuckets,
	}, []string{"workload"})

	HeartbeatFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_heartbeat_failures_total",
		Help: "Tổng số lần ghi heartbeat thất bại",
	})

	LeaseLostTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_lease_lost_total",
		Help: "Tổng số lần bị mất lease",
	})

	WorkerPanicsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_worker_panics_total",
		Help: "Tổng số lần worker bị panic",
	})

	DBWriteDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "scanner_db_write_duration_seconds",
		Help:    "Thời gian ghi dữ liệu vào DB",
		Buckets: prometheus.DefBuckets,
	})

	// Gauges
	PendingTasks = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "scanner_pending_tasks",
		Help: "Số lượng task đang chờ xử lý",
	}, []string{"workload"})

	ProcessingTasks = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "scanner_processing_tasks",
		Help: "Số lượng task đang được xử lý",
	}, []string{"workload"})

	RetryQueueSize = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "scanner_retry_queue_size",
		Help: "Kích thước hàng đợi retry",
	}, []string{"workload"})

	// 5. Metrics Vận hành Chuyên sâu (Phase 2C)
	HeartbeatLatencySeconds = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "scanner_heartbeat_latency_seconds",
		Help:    "Thời gian (độ trễ) khi thực hiện ghi heartbeat xuống DB",
		Buckets: []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5},
	})

	OutboxPendingTotal = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "scanner_outbox_pending_total",
		Help: "Tổng số lượng outbox event đang chờ đẩy đi Kafka",
	})

	TaskStuckTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_task_stuck_total",
		Help: "Số lượng task bị treo (stuck) không bao giờ hoàn thành",
	})

	OrphanRecoveredTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_orphan_recovered_total",
		Help: "Số lượng orphan task (task mồ côi bị sập do chết worker) được phục hồi",
	})

	LeaseRenewFailuresTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "scanner_lease_renew_failures_total",
		Help: "Tổng số lần Worker thất bại khi cố gắng gia hạn Lease",
	})

	RetryBackoffSeconds = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "scanner_retry_backoff_seconds",
		Help:    "Thời gian chờ (backoff delay) được áp dụng khi schedule retry",
		Buckets: []float64{1, 5, 15, 30, 60, 120, 300},
	})

	TaskQueueLatencySeconds = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "scanner_task_queue_latency_seconds",
		Help:    "Thời gian trễ từ khi Task được Enqueue cho đến khi Worker bắt đầu xử lý",
		Buckets: []float64{0.1, 0.5, 1, 2, 5, 10, 30, 60, 300},
	}, []string{"workload"})
)

