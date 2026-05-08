package scanner

import (
	"context"
	"net/http"
	"time"

	"golang.org/x/time/rate"
)

// doRequestWithRetry thực hiện HTTP request với cơ chế retry 3 lần khi gặp lỗi network.
// Dùng chung cho toàn bộ các Scanner (XSS, SQLi, etc.)
func doRequestWithRetry(ctx context.Context, client *http.Client, req *http.Request, limiter *rate.Limiter) (*http.Response, error) {
	var resp *http.Response
	var err error
	maxRetries := 3

	for attempt := 1; attempt <= maxRetries; attempt++ {
		if limiter != nil {
			_ = limiter.Wait(ctx)
		}

		resp, err = client.Do(req)
		if err == nil {
			return resp, nil
		}

		// Nếu là lần thử cuối cùng hoặc context đã bị cancel, không cần chờ nữa
		if attempt == maxRetries || ctx.Err() != nil {
			break
		}

		// Chờ trước khi thử lại (Exponential Backoff: 1s, 2s...)
		time.Sleep(time.Duration(attempt) * time.Second)

		// Tạo lại request body nếu cần (vì client.Do có thể đã tiêu thụ nó)
		if req.GetBody != nil {
			req.Body, _ = req.GetBody()
		}
	}
	return nil, err
}
