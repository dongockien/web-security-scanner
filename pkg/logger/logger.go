package logger

import (
	"fmt"
	"os"
	"strings"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"gopkg.in/natefinch/lumberjack.v2"
)

var Log *zap.Logger

func InitLogger() {
	mode := os.Getenv("APP_MODE")
	if mode == "" {
		mode = "development"
	}

	// 1. Cấu hình Encoder (Định dạng Log)
	var encoderConfig zapcore.EncoderConfig
	if mode == "development" {
		encoderConfig = zap.NewDevelopmentEncoderConfig()
		encoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	} else {
		encoderConfig = zap.NewProductionEncoderConfig()
		encoderConfig.TimeKey = "timestamp"
		encoderConfig.EncodeTime = zapcore.ISO8601TimeEncoder
	}

	// Đảm bảo thư mục logs tồn tại
	if err := os.MkdirAll("logs", 0755); err != nil {
		panic("Cannot create logs directory: " + err.Error())
	}

	// 2. Thiết lập Log Rotation (Ghi ra file)
	// BẢN VÁ ENTERPRISE: Sử dụng PID để tránh xung đột khóa file (File Lock) trên Windows
	// khi chạy nhiều Worker song song trên cùng một thư mục.
	logFileName := fmt.Sprintf("logs/scanner-%d.log", os.Getpid())
	fileWriter := zapcore.AddSync(&lumberjack.Logger{
		Filename:   logFileName,
		MaxSize:    100,  // megabytes
		MaxBackups: 10,   // số lượng file cũ tối đa
		MaxAge:     30,   // số ngày giữ log tối đa
		Compress:   true, // nén file log cũ
	})

	// 0. Đọc Log Level từ môi trường (Chuẩn Enterprise: Cho phép chỉnh độ chi tiết mà không sửa code)
	logLevel := zapcore.InfoLevel
	envLevel := strings.ToLower(os.Getenv("LOG_LEVEL"))
	switch envLevel {
	case "debug":
		logLevel = zapcore.DebugLevel
	case "warn":
		logLevel = zapcore.WarnLevel
	case "error":
		logLevel = zapcore.ErrorLevel
	}

	// 3. Thiết lập các Core (Luồng log)
	// Luồng 1: Console (Terminal) - Độ chi tiết phụ thuộc vào cấu hình môi trường
	consoleCore := zapcore.NewCore(
		zapcore.NewConsoleEncoder(encoderConfig),
		zapcore.AddSync(os.Stdout),
		zap.NewAtomicLevelAt(logLevel),
	)

	// Luồng 2: File - Ghi toàn bộ từ DEBUG trở lên để phục vụ điều tra
	fileCore := zapcore.NewCore(
		zapcore.NewJSONEncoder(encoderConfig),
		fileWriter,
		zap.NewAtomicLevelAt(zapcore.DebugLevel),
	)

	// 4. Kết hợp các Core bằng NewTee
	core := zapcore.NewTee(consoleCore, fileCore)

	// 5. Build Logger
	l := zap.New(core, zap.AddCaller())
	Log = l
	zap.ReplaceGlobals(l)
}

// Named trả về một logger có gắn tên module (ví dụ: api, worker, crawler)
// Giúp lọc log dễ dàng trong các hệ thống lớn.
func Named(module string) *zap.Logger {
	return Log.With(zap.String("module", strings.ToLower(module)))
}
