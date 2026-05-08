package worker

import (
	"context"
	"strings"

	"github.com/dongockien/web-security-scanner/pkg/logger"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"go.uber.org/zap"
)

func StartControlSubscriber(ctx context.Context) {
	pubsub := myredis.Client.Subscribe(ctx, "scan-control")
	defer pubsub.Close()

	ch := pubsub.Channel()
	logger.Log.Info("Worker: Bắt đầu lắng nghe tín hiệu Stop từ kênh Redis 'scan-control'")

	for {
		select {
		case <-ctx.Done():
			logger.Log.Info("Worker: Ngừng lắng nghe tín hiệu Control (Graceful Shutdown)")
			return
		case msg := <-ch:
			// Lệnh sẽ có dạng: cancel:uuid
			parts := strings.SplitN(msg.Payload, ":", 2)
			if len(parts) == 2 && parts[0] == "cancel" {
				scanID := parts[1]
				logger.Log.Info("Worker: Nhận được tín hiệu CANCEL từ Gateway", zap.String("scan_id", scanID))

				// Truy tìm ScanID trong bộ nhớ cục bộ của Worker này
				if cancelIntf, ok := ActiveScans.Load(scanID); ok {
					if cancelFunc, valid := cancelIntf.(context.CancelFunc); valid {
						logger.Log.Warn("Worker: Phát hiện process đang chạy trên node này. Kích hoạt KILL SWITCH (Cancel Context) lập tức!", zap.String("scan_id", scanID))
						cancelFunc()
						ActiveScans.Delete(scanID)
					}
				} else {
					logger.Log.Debug("Worker: Lệnh CANCEL bị bỏ qua (Process không chạy trên node này)", zap.String("scan_id", scanID))
				}
			}
		}
	}
}
