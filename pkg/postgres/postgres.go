package postgres

import (
	"fmt"
	"time"

	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/jmoiron/sqlx"
	_ "github.com/lib/pq"
)

func NewDB(cfg *config.Config) (*sqlx.DB, error) {
	dsn := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=%s",
		cfg.DBHost,
		cfg.DBPort,
		cfg.DBUser,
		cfg.DBPassword,
		cfg.DBName,
		cfg.DBSSLMode,
	)

	var db *sqlx.DB
	var err error
	maxRetries := 5
	baseDelay := 1 * time.Second

	for i := 0; i < maxRetries; i++ {
		db, err = sqlx.Connect("postgres", dsn)
		if err == nil {
			break
		}

		// Calculate jittered exponential backoff
		delay := baseDelay * time.Duration(1<<i)
		jitter := time.Duration(float64(delay) * 0.2 * (0.5 - float64(time.Now().UnixNano()%1000)/1000.0))
		time.Sleep(delay + jitter)
	}

	if err != nil {
		return nil, fmt.Errorf("Không thể kết nối database sau %d lần thử: %w", maxRetries, err)
	}

	// Giới hạn kết nối được nâng lên để xử lý Worker Pool quy mô lớn (50+ goroutines)
	db.SetMaxOpenConns(100)
	db.SetMaxIdleConns(20)
	db.SetConnMaxLifetime(5 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("Không thể ping database: %w", err)
	}
	return db, nil
}
