package redis

import (
	"context"
	"fmt"
	"time"

	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

var Client *redis.Client

func InitRedis(cfg *config.Config) error {
	addr := fmt.Sprintf("%s:%s", cfg.RedisHost, cfg.RedisPort)

	Client = redis.NewClient(&redis.Options{
		Addr:     addr,
		Password: cfg.RedisPassword,
		DB:       0,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := Client.Ping(ctx).Result()
	if err != nil {
		logger.Log.Error("Không thể kết nối tới Redis", zap.Error(err), zap.String("address", addr))
		return err
	}

	logger.Log.Info("Kết nối Redis Cache thành công!", zap.String("address", addr))
	return nil
}

func Close() error {
	if Client != nil {
		return Client.Close()
	}
	return nil
}
