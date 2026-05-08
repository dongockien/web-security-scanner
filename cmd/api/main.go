package main

import (
	"context"
	"fmt"
	"net/http"

	"github.com/dongockien/web-security-scanner/internal/core/handler"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/core/service"
	"github.com/dongockien/web-security-scanner/pkg/auth"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/middleware"
	"github.com/dongockien/web-security-scanner/pkg/postgres"
	"github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/dongockien/web-security-scanner/pkg/websocket"
	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus/promhttp"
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
	logger.InitLogger()
	l := logger.Named("api")

	l.Info("Starting Web Security Scanner API...",
		zap.String("port", cfg.ServerPort),
		zap.String("mode", cfg.ServerMode),
	)

	// 3. Connect PostgreSQL
	db, err := postgres.NewDB(cfg)
	if err != nil {
		l.Fatal("Failed to connect to PostgreSQL", zap.Error(err))
	}
	defer db.Close()
	l.Info("Successfully connected to PostgreSQL connection pool!")

	if err := redis.InitRedis(cfg); err != nil {
		l.Fatal("Failed to connect to Redis for API", zap.Error(err))
	}
	defer redis.Close()

	// 4. Connect Kafka Producer
	producer, err := kafka.NewProducer([]string{cfg.KafkaBrokers})
	if err != nil {
		l.Fatal("Failed to init Kafka Producer", zap.Error(err))
	}
	defer producer.Close()
	l.Info("Successfully connected to Kafka!")

	// 5. Setup Clean Architecture layers
	scanRepo := repository.NewScanRepository(db)
	scanService := service.NewScanService(scanRepo, producer)
	scanHandler := handler.NewScanHandler(scanService)

	userRepo := repository.NewUserRepository(db)
	authService := service.NewAuthService(userRepo)
	authHandler := handler.NewAuthHandler(authService, cfg)

	vulnConsumer, err := kafka.NewConsumer([]string{cfg.KafkaBrokers}, "api-vuln-group")
	if err != nil {
		logger.Log.Fatal("Failed to init Kafka Consumer for API", zap.Error(err))
	}
	defer vulnConsumer.Close()
	go func() {
		logger.Log.Info("API Server đang lắng nghe topic 'vuln-events'...")
		if err := vulnConsumer.Start(context.Background(), []string{"vuln-events"}, &handler.VulConsumerHandler{}); err != nil {
			logger.Log.Error("Lỗi Vuln Consumer", zap.Error(err))
		}
	}()
	// 6. Setup Gin Router
	if cfg.ServerMode == "production" {
		gin.SetMode(gin.ReleaseMode)
	}
	// Thay vì dùng gin.Default() in ra mọi thứ, ta cấu hình bộ lọc Log
	router := gin.New()

	// Cấu hình bỏ qua không in log cho đường dẫn /metrics
	router.Use(gin.LoggerWithConfig(gin.LoggerConfig{
		SkipPaths: []string{"/metrics"},
	}))
	router.Use(gin.Recovery())
	router.Use(middleware.CORS())

	// CẤU HÌNH API METRICS VỚI CORS MỞ RỘNG (Public access)
	router.GET("/metrics", func(c *gin.Context) {
		// Bơm Header cho phép Frontend JS đọc trực tiếp (Ghi đè cấu hình CORS mặc định)
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "GET")

		// Gọi handler chuẩn của Prometheus
		promhttp.Handler().ServeHTTP(c.Writer, c.Request)
	})

	go websocket.GlobalHub.Run()

	v1 := router.Group("/api/v1")
	{
		v1.POST("/login", authHandler.Login)
		scans := v1.Group("/scans")
		scans.Use(middleware.JWTAuth(cfg.JWTSecret))
		{
			scans.POST("", middleware.RateLimit(redis.Client, "5-M"), scanHandler.CreateScan)
			scans.GET("/:id", scanHandler.GetScan)
			scans.GET("", scanHandler.GetScans)
			scans.GET("/:id/summary", scanHandler.GetScanSummary)
			scans.POST("/:id/cancel", scanHandler.CancelScan)
			scans.POST("/:id/pause", scanHandler.PauseScan)
			scans.POST("/:id/resume", scanHandler.ResumeScan)
		}
	}
	// CỔNG WEBSOCKET BẢO MẬT (Chỉ cho phép kết nối khi có Token hợp lệ)
	router.GET("/ws", func(c *gin.Context) {
		tokenString := c.Query("token")
		if tokenString == "" {
			logger.Log.Warn("Từ chối kết nối WebSocket: Thiếu token")
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Thiếu token xác thực"})
			return
		}

		// Sử dụng package auth để kiểm tra token
		_, err := auth.ValidateToken(tokenString, cfg.JWTSecret)
		if err != nil {
			logger.Log.Warn("Từ chối kết nối WebSocket: Token không hợp lệ", zap.Error(err))
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Token hết hạn hoặc không hợp lệ"})
			return
		}

		// Nếu hợp lệ, nâng cấp kết nối lên WebSocket
		websocket.ServeWS(c)
	})
	// 7. Start Server
	serverAddr := fmt.Sprintf(":%s", cfg.ServerPort)
	logger.Log.Info("API Server is running", zap.String("address", serverAddr))

	if err := router.Run(serverAddr); err != nil {
		logger.Log.Fatal("Failed to start server", zap.Error(err))
	}
}
