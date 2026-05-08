package logger

import (
	"os"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var Log *zap.Logger

func InitLogger() {
	mode := os.Getenv("APP_MODE")
	if mode == "" {
		mode = "development"
	}

	var config zap.Config
	if mode == "development" {
		config = zap.NewDevelopmentConfig()
		config.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	} else {
		config = zap.NewProductionConfig()
		config.EncoderConfig.TimeKey = "timestamp"
		config.EncoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	}

	// [ENTERPRISE STANDARD]: Mặc định là InfoLevel để chống ngập lụt Log (Log Flooding).
	// Chỉ cho phép in Debug (các HTTP Payload Fuzzing) khi Dev chỉ định rõ ràng qua ENV.
	logLevelStr := os.Getenv("LOG_LEVEL")
	if strings.ToLower(logLevelStr) == "debug" {
		config.Level = zap.NewAtomicLevelAt(zapcore.DebugLevel)
	} else {
		config.Level = zap.NewAtomicLevelAt(zapcore.InfoLevel)
	}

	config.OutputPaths = []string{"stdout"}
	l, err := config.Build(zap.AddCaller())
	if err != nil {
		os.Exit(1)
	}
	Log = l
	zap.ReplaceGlobals(l)
}

// Named trả về một logger có gắn tên module (ví dụ: api, worker, crawler)
// Giúp lọc log dễ dàng trong các hệ thống lớn.
func Named(module string) *zap.Logger {
	return Log.With(zap.String("module", strings.ToLower(module)))
}
