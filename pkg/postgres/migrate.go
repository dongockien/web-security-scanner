package postgres

import (
	"database/sql"
	"embed"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

// FS nhúng thư mục migrations vào binary
//go:embed migrations/*.sql
var migrationsFS embed.FS

// RunMigrations tự động chạy các file .sql nhúng (Bản tối ưu Enterprise Grade)
func RunMigrations(dbURL string) error {
	start := time.Now()

	// 1. Kiểm tra kết nối DB trước (Pre-flight)
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		return fmt.Errorf("không thể mở kết nối DB: %w", err)
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return fmt.Errorf("Database không phản hồi (Ping failed): %w", err)
	}
	db.Close()

	// 2. Chuẩn bị nguồn iofs
	d, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("không thể khởi tạo iofs: %w", err)
	}

	m, err := migrate.NewWithSourceInstance("iofs", d, dbURL)
	if err != nil {
		return fmt.Errorf("không thể tạo instance migrate: %w", err)
	}
	defer m.Close()

	// 3. Cơ chế cứu hộ khẩn cấp: Force Version qua biến môi trường (MIGRATE_FORCE_VERSION)
	if forceVerStr := os.Getenv("MIGRATE_FORCE_VERSION"); forceVerStr != "" {
		if v, err := strconv.Atoi(forceVerStr); err == nil {
			logger.Log.Warn("🛠️ [Migration] Phát hiện yêu cầu FORCE VERSION từ biến môi trường", zap.Int("version", v))
			if err := m.Force(v); err != nil {
				return fmt.Errorf("lỗi khi thực hiện force version %d: %w", v, err)
			}
			logger.Log.Info("✅ [Migration] Đã force version thành công. Tiếp tục chạy Up...")
		}
	}

	// 4. Kiểm tra trạng thái Dirty
	version, dirty, err := m.Version()
	if err != nil && err != migrate.ErrNilVersion {
		return fmt.Errorf("không thể lấy phiên bản hiện tại: %w", err)
	}
	if dirty {
		logger.Log.Error("❌ [CRITICAL] Database bị DIRTY! Hãy đặt biến môi trường MIGRATE_FORCE_VERSION=<version> để sửa.", 
			zap.Uint("version", version))
		return fmt.Errorf("database bị dirty ở phiên bản %d", version)
	}

	// 5. Thực thi Up
	logger.Log.Info("🚀 [Migration] Đang kiểm tra schema...")
	if err := m.Up(); err != nil {
		if err == migrate.ErrNoChange {
			logger.Log.Info("✅ Database đã đồng bộ.", zap.Duration("took", time.Since(start)))
			return nil
		}
		return fmt.Errorf("lỗi khi chạy migration: %w", err)
	}

	logger.Log.Info("✨ [Migration] Cập nhật Database thành công!", zap.Duration("took", time.Since(start)))
	return nil
}
