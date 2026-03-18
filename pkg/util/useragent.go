package util

import (
	"bufio"
	"math/rand"
	"os"

	"github.com/dongockien/web-security-scanner/pkg/logger"
	"go.uber.org/zap"
)

var userAgents []string

func LoadUserAgents(filepath string) error {
	file, err := os.Open(filepath)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		ua := scanner.Text()
		if ua != "" {
			userAgents = append(userAgents, ua)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}

	logger.Log.Info("Đã nạp danh sách User-Agents vào bộ nhớ", zap.Int("count", len(userAgents)))
	return nil
}

func GetRandomUserAgent() string {
	if len(userAgents) == 0 {
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/122.0.0.0 Safari/537.36"
	}
	return userAgents[rand.Intn(len(userAgents))]
}
