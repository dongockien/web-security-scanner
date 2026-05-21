package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/infrastructure/publisher"
	"github.com/dongockien/web-security-scanner/internal/infrastructure/queue"
	"github.com/dongockien/web-security-scanner/internal/worker"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dongockien/web-security-scanner/internal/worker/engine"
	"github.com/dongockien/web-security-scanner/internal/worker/orchestrator"
	"github.com/dongockien/web-security-scanner/internal/worker/outbox"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/postgres"
	"github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"go.uber.org/zap"
)

func main() {
	cfg, err := config.LoadConfig(".")
	if err != nil {
		fmt.Printf("Cannot load config: %v\n", err)
		return
	}
	logger.InitLogger()
	l := logger.Named("worker")

	l.Info("Starting Scan Worker Service...")

	// Nạp User Agents
	util.LoadUserAgents("configs/user_agents.txt")

	db, err := postgres.NewDB(cfg)
	if err != nil {
		l.Fatal("Failed to connect to PostgreSQL", zap.Error(err))
	}
	defer db.Close()
	// Áp dụng cấu hình này làm mặc định cho toàn bộ ứng dụng

	if err := redis.InitRedis(cfg); err != nil {
		logger.Log.Fatal("Failed to connect to Redis", zap.Error(err))
	}
	defer redis.Close()

	producer, err := kafka.NewProducer([]string{cfg.KafkaBrokers})
	if err != nil {
		logger.Log.Fatal("Failed to init Kafka Producer", zap.Error(err))
	}
	defer producer.Close()

	// [QUY CHUẨN: TỰ ĐỘNG KHỞI TẠO HẠ TẦNG CÓ KHÓA PHÂN TÁN]
	lockKey := "lock:kafka:bootstrap"
	isLocked, err := redis.Client.SetNX(context.Background(), lockKey, "locked", 30*time.Second).Result()
	if err == nil && isLocked {
		l.Info("Đang giữ khóa phân tán, bắt đầu khởi tạo hạ tầng Kafka...")
		highThroughput := []string{"endpoint-jobs"}
		normalTopics := []string{"scan-jobs", "vuln-events", "scan-jobs-dlq"}
		if err := kafka.EnsureTopics([]string{cfg.KafkaBrokers}, cfg.KafkaPartitions, highThroughput, normalTopics); err != nil {
			l.Error("Không thể khởi tạo hạ tầng Kafka", zap.Error(err))
		}
	}

	// 1. Khởi tạo Repository
	scanRepo := repository.NewScanRepository(db)

	scanEngine := engine.NewScanEngine(scanRepo, producer, cfg)
	// thêm biến producer vào cho Handler sử dụng
	scanWorkerHandler := worker.NewScanConsumerHandler(scanRepo, scanEngine, producer)

	vulnPublisher := publisher.NewKafkaVulnerabilityPublisher(producer, "vuln-events")
	resultProcessor := orchestrator.NewResultProcessor(scanRepo, vulnPublisher)
	taskQueue := queue.NewKafkaEndpointJobQueue(producer, "endpoint-jobs")
	orch := orchestrator.NewScanOrchestrator(scanRepo, resultProcessor, taskQueue, cfg)
	endpointWorkerHandler := worker.NewEndpointConsumerHandler(orch, cfg.WorkerPoolSize)

	scanGroup := cfg.KafkaScanGroup
	if scanGroup == "" {
		scanGroup = "scan-worker-group"
	}
	// Consumer cho Scan Jobs (Crawler/Orchestrator)
	consumer, err := kafka.NewConsumer([]string{cfg.KafkaBrokers}, scanGroup)
	if err != nil {
		logger.Log.Fatal("Failed to init Kafka Consumer", zap.Error(err))
	}
	defer consumer.Close()

	endpointGroup := cfg.KafkaEndpointGroup
	if endpointGroup == "" {
		endpointGroup = "endpoint-worker-group"
	}
	// Consumer cho Endpoint Jobs (Fuzzer/Micro-tasks)
	endpointConsumer, err := kafka.NewConsumer([]string{cfg.KafkaBrokers}, endpointGroup)
	if err != nil {
		logger.Log.Fatal("Failed to init Endpoint Kafka Consumer", zap.Error(err))
	}
	defer endpointConsumer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigterm := make(chan os.Signal, 1)
	signal.Notify(sigterm, syscall.SIGINT, syscall.SIGTERM)

	// Khởi chạy Goroutine lắng nghe tín hiệu Control từ Redis
	go worker.StartControlSubscriber(ctx)

	// [TRANSACTIONAL OUTBOX RELAY]: Outbox Relay Worker chạy nền.
	// Đọc outbox_events từ DB và publish lên Kafka với exponential backoff retry.
	// Mỗi worker instance đều chạy 1 relay, FOR UPDATE SKIP LOCKED đảm bảo không duplicate.
	relayWorker := outbox.NewRelayWorker(scanRepo, producer)
	go relayWorker.Run(ctx)

	// [BẢN VÁ ORCHESTRATION]: Khởi chạy background daemon để hồi sinh zombie tasks (Zombie Task Recovery)
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Thực thi tìm và giải cứu các zombie tasks bị treo
				tasks, err := scanRepo.ResetZombieTasks(ctx, 120)
				if err != nil {
					l.Error("❌ [Recovery] Lỗi khi giải cứu zombie tasks", zap.Error(err))
				} else if len(tasks) > 0 {
					l.Info("🛠️ [Recovery] Đã phát hiện và phục hồi các zombie tasks bị treo (Transactional Outbox sẽ tự động phát tán lại)", zap.Int("count", len(tasks)))
				}
			}
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// 1. Lắng nghe topic 'scan-jobs'
	go func() {
		defer wg.Done()
		logger.Log.Info("Worker is listening to kafka topic 'scan-jobs'...")
		if err := consumer.Start(ctx, []string{"scan-jobs"}, scanWorkerHandler); err != nil {
			logger.Log.Error("Scan Consumer stopped with error", zap.Error(err))
		}
	}()

	// 2. Lắng nghe topic 'endpoint-jobs'
	go func() {
		defer wg.Done()
		logger.Log.Info("Worker is listening to kafka topic 'endpoint-jobs'...")
		if err := endpointConsumer.Start(ctx, []string{"endpoint-jobs"}, endpointWorkerHandler); err != nil {
			logger.Log.Error("Endpoint Consumer stopped with error", zap.Error(err))
		}
	}()

	go func() {
		http.Handle("/metrics", promhttp.Handler())
		metricsAddr := os.Getenv("METRICS_PORT")
		if metricsAddr == "" {
			metricsAddr = cfg.MetricsPort
		}
		if metricsAddr == "" {
			metricsAddr = ":0" // Hệ thống tự chọn port trống
		} else if metricsAddr[0] != ':' {
			metricsAddr = ":" + metricsAddr
		}

		ln, err := net.Listen("tcp", metricsAddr)
		if err != nil {
			logger.Log.Error("Lỗi bind port metrics", zap.Error(err))
			return
		}
		logger.Log.Info("Đang khởi động server Metrics...", zap.String("addr", ln.Addr().String()))
		if err := http.Serve(ln, nil); err != nil {
			logger.Log.Error("Lỗi server metrics (Worker vẫn tiếp tục chạy)", zap.Error(err))
		}
	}()
	<-sigterm // Chờ tín hiệu tắt máy (Ctrl+C hoặc Docker Stop)

	logger.Log.Info("⚠️ Nhận tín hiệu tắt máy. Đang thực hiện Graceful Shutdown (Chờ tối đa 30s)...")
	cancel() // 1. Hủy context để Consumer ngừng nhận thêm Job mới

	// [FIX LỖI Ctrl+C TREO]: Phải Hủy toàn bộ các phiên quét đang chạy để Engine lập tức dừng lại
	worker.ActiveScans.Range(func(key, value interface{}) bool {
		cancelFn := value.(context.CancelFunc)
		cancelFn()
		return true
	})

	// 2. Tạo một channel báo hiệu khi các Consumer đã dừng
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	// 3. Chờ đợi có kiểm soát (Select timeout)
	select {
	case <-done:
		logger.Log.Info("✅ Toàn bộ tiến trình quét đang chạy đã hoàn tất an toàn. Rút điện!")
	case <-time.After(30 * time.Second):
		logger.Log.Warn("🚨 Hết thời gian chờ (30s). Bắt buộc đóng ứng dụng!")
	}
}
