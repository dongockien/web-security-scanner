package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/dongockien/web-security-scanner/internal/worker/engine"
	"github.com/dongockien/web-security-scanner/internal/worker/pool"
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
	// Khởi tạo Global Connection Pool cho toàn bộ HTTP Client trong App
	// Tái sử dụng kết nối TCP (Keep-Alive) và kiểm soát luồng động từ Config
	defaultTransport := http.DefaultTransport.(*http.Transport).Clone()

	// Lấy số liệu từ cấu hình (Nếu quên set thì fallback về 20)
	maxConns := cfg.MaxConnsPerHost
	if maxConns <= 0 {
		maxConns = 20
	}

	defaultTransport.MaxConnsPerHost = maxConns
	defaultTransport.MaxIdleConns = 100
	defaultTransport.MaxIdleConnsPerHost = 100

	http.DefaultTransport = defaultTransport

	logger.InitLogger(cfg.ServerMode)
	defer logger.Log.Sync()
	logger.Log.Info("Starting Scan Worker Service...")

	if err := util.LoadUserAgents("configs/user_agents.txt"); err != nil {
		// Báo lỗi nhẹ (Warn) nhưng vẫn cho chạy tiếp vì đã có Fallback an toàn
		logger.Log.Warn("Không tìm thấy file user_agents.txt, sẽ dùng UA mặc định", zap.Error(err))
	}
	db, err := postgres.NewDB(cfg)
	if err != nil {
		logger.Log.Fatal("Failed to connect to PostgreSQL", zap.Error(err))
	}
	defer db.Close()
	// Áp dụng cấu hình này làm mặc định cho toàn bộ ứng dụng

	if err := redis.InitRedis(cfg); err != nil {
		logger.Log.Fatal("Failed to connect to Redis", zap.Error(err))
	}
	defer redis.Close()

	// KHỞI ĐỘNG GLOBAL POOL VỚI SỐ LƯỢNG LUỒNG TỪ CONFIG
	pool.InitGlobalPool(cfg.WorkerPoolSize)

	producer, err := kafka.NewProducer([]string{cfg.KafkaBrokers})
	if err != nil {
		logger.Log.Fatal("Failed to init Kafka Producer", zap.Error(err))
	}
	defer producer.Close()
	// 1. Khởi tạo Repository
	scanRepo := repository.NewScanRepository(db)

	scanEngine := engine.NewScanEngine(scanRepo, producer)
	// thêm biến producer vào cho Handler sử dụng
	scanWorkerHandler := worker.NewScanConsumerHandler(scanEngine, producer)

	consumer, err := kafka.NewConsumer([]string{cfg.KafkaBrokers}, "scan-worker-group")
	if err != nil {
		logger.Log.Fatal("Failed to init Kafka Consumer", zap.Error(err))
	}
	defer consumer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigterm := make(chan os.Signal, 1)
	signal.Notify(sigterm, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		logger.Log.Info("Worker is listening to kafka topic 'scan-jobs'...")
		if err := consumer.Start(ctx, []string{"scan-jobs"}, scanWorkerHandler); err != nil {
			logger.Log.Error("Consumer stopped with error", zap.Error(err))
		}
	}()

	go func() {
		http.Handle("/metrics", promhttp.Handler())
		logger.Log.Info("Metrics của Worker đang chạy trên cổng 2112...")
		if err := http.ListenAndServe(":2112", nil); err != nil {
			logger.Log.Fatal("Lỗi server metrics", zap.Error(err))
		}
	}()
	<-sigterm // Chờ tín hiệu tắt máy (Ctrl+C hoặc Docker Stop)

	logger.Log.Info("⚠️ Nhận tín hiệu tắt máy. Đang thực hiện Graceful Shutdown (Chờ tối đa 30s)...")
	cancel() // 1. Hủy context để Consumer ngừng nhận thêm Job mới

	// 2. Tạo một channel báo hiệu khi Pool đã dọn dẹp xong
	done := make(chan struct{})
	go func() {
		pool.GlobalPool.Stop() // Lệnh này sẽ đứng chờ (Block) cho đến khi tất cả Worker làm xong Job cuối
		close(done)
	}()

	// 3. Chờ đợi có kiểm soát (Select timeout)
	select {
	case <-done:
		logger.Log.Info("✅ Toàn bộ tiến trình quét đang chạy đã hoàn tất an toàn. Rút điện!")
	case <-time.After(30 * time.Second):
		logger.Log.Warn("🚨 Hết thời gian chờ (30s). Bắt buộc đóng ứng dụng để giải phóng RAM/CPU!")
	}
}
