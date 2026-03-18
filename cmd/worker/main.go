package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker"

	"github.com/dongockien/web-security-scanner/internal/worker/engine"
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

	if err := redis.InitRedis(cfg); err != nil {
		logger.Log.Fatal("Failed to connect to Redis", zap.Error(err))
	}
	defer redis.Close()
	// 1. Khởi tạo Repository
	scanRepo := repository.NewScanRepository(db)

	scanEngine := engine.NewScanEngine(scanRepo)
	scanWorkerHandler := worker.NewScanConsumerHandler(scanEngine)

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

	<-sigterm
	logger.Log.Info("Worker is shutting down gracefully...")
	cancel()
}
