package main

import (
	"fmt"

	"github.com/dongockien/web-security-scanner/internal/core/handler"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/core/service"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/middleware"
	"github.com/dongockien/web-security-scanner/pkg/postgres"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func main() {
	// 1. Load config
	cfg, err := config.LoadConfig(".")
	if err != nil {
		fmt.Printf("Cannot load config: %v\n", err)
		return
	}

	// 2. Init logger
	logger.InitLogger(cfg.ServerMode)
	defer logger.Log.Sync()

	logger.Log.Info("Starting Web Security Scanner API...",
		zap.String("port", cfg.ServerPort),
		zap.String("mode", cfg.ServerMode),
	)

	// 3. Connect PostgreSQL
	db, err := postgres.NewDB(cfg)
	if err != nil {
		logger.Log.Fatal("Failed to connect to PostgreSQL", zap.Error(err))
	}
	defer db.Close()
	logger.Log.Info("Successfully connected to PostgreSQL connection pool!")

	// 4. Connect Kafka Producer
	producer, err := kafka.NewProducer([]string{cfg.KafkaBrokers})
	if err != nil {
		logger.Log.Fatal("Failed to init Kafka Producer", zap.Error(err))
	}
	defer producer.Close()
	logger.Log.Info("Successfully connected to Kafka!")

	// 5. Setup Clean Architecture layers
	scanRepo := repository.NewScanRepository(db)
	scanService := service.NewScanService(scanRepo, producer)
	scanHandler := handler.NewScanHandler(scanService)

	userRepo := repository.NewUserRepository(db)
	authService := service.NewAuthService(userRepo)
	authHandler := handler.NewAuthHandler(authService, cfg)
	// 6. Setup Gin Router
	if cfg.ServerMode == "production" {
		gin.SetMode(gin.ReleaseMode)
	}
	router := gin.Default()

	v1 := router.Group("/api/v1")
	{
		v1.POST("/login", authHandler.Login)
		scans := v1.Group("/scans")
		scans.Use(middleware.JWTAuth(cfg.JWTSecret))
		{
			scans.POST("", scanHandler.CreateScan)
			scans.GET("/:id", scanHandler.GetScan)
			scans.GET("", scanHandler.GetScans)
		}
	}

	// 7. Start Server
	serverAddr := fmt.Sprintf(":%s", cfg.ServerPort)
	logger.Log.Info("API Server is running", zap.String("address", serverAddr))

	if err := router.Run(serverAddr); err != nil {
		logger.Log.Fatal("Failed to start server", zap.Error(err))
	}
}
