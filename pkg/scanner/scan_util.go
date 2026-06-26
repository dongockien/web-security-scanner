package scanner

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/dongockien/web-security-scanner/pkg/errors"
)

type RetryMode int

const (
	RetryNone RetryMode = iota
	RetryTransient
	RetryRateLimited
	RetryIdempotent
	RetryBestEffort
)

type RetryPolicy struct {
	Mode                 RetryMode
	MaxAttempts          int
	RetryableStatusCodes []int
}

// doRequestWithRetry thực hiện HTTP request với cơ chế retry an toàn, được kiểm soát bởi RetryPolicy.
func doRequestWithRetry(ctx context.Context, client *http.Client, req *http.Request, limiter Limiter, policy RetryPolicy) (*http.Response, error) {
	var resp *http.Response
	var err error
	maxRetries := policy.MaxAttempts
	if maxRetries <= 0 {
		maxRetries = 1
	}
	if policy.Mode == RetryNone {
		maxRetries = 1
	}

	backoff := 2 * time.Second
	const maxBackoff = 30 * time.Second // [BẢN VÁ]: Giới hạn trần (Max Backoff)

	req = req.WithContext(ctx)

	for attempt := 1; attempt <= maxRetries; attempt++ {
		if limiter != nil {
			if err := limiter.Wait(ctx); err != nil {
				return nil, err
			}
		}

		resp, err = client.Do(req)

		// Xử lý thành công (Mạng thông suốt)
		if err == nil {
			// Bị cản lại bởi Rate Limit (429) hoặc Server Quá tải (503)
			if resp.StatusCode == 429 || resp.StatusCode == 503 {

				// [BẢN VÁ CRITICAL]: Xử lý kiệt sức (Exhaustion)
				// Nếu đã retry đến lần cuối mà vẫn bị chặn, KHÔNG continue nữa.
				if attempt == maxRetries {
					// Trả về resp chứa mã 429 và một lỗi rõ ràng để tránh (nil, nil)
					return resp, errors.New(errors.ErrTypeRateLimit, fmt.Sprintf("server repeatedly returned %d", resp.StatusCode), nil)
				}

				resp.Body.Close()

				delay := backoff
				if retryAfter := resp.Header.Get("Retry-After"); retryAfter != "" {
					// Thử parse theo số giây (Phổ biến nhất)
					if sec, parseErr := strconv.Atoi(retryAfter); parseErr == nil {
						delay = time.Duration(sec) * time.Second
					} else {
						// [BẢN VÁ]: Thử parse theo HTTP-Date (RFC 7231)
						if t, parseErr := time.Parse(http.TimeFormat, retryAfter); parseErr == nil {
							delay = time.Until(t)
							if delay < 0 {
								delay = backoff
							} // Ngày trong quá khứ -> dùng backoff mặc định
						}
					}
				}

				// Giới hạn thời gian chờ tối đa
				if delay > maxBackoff {
					delay = maxBackoff
				}

				// Ngủ an toàn có kiểm soát Context
				select {
				case <-time.After(delay):
					// Hết hạn phạt, tiếp tục vòng lặp
				case <-ctx.Done():
					return nil, ctx.Err()
				}

				// Tăng thời gian phạt cho lần sau
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
				continue
			}

			// Thành công thực sự (Mã 200, 404, 500...)
			return resp, nil
		}

		// Xử lý lỗi Network (Timeout, DNS, Connection Refused...)
		if attempt == maxRetries || ctx.Err() != nil {
			break
		}

		// Calculate jittered exponential backoff for network errors
		delay := time.Duration(attempt) * time.Second
		jitter := time.Duration(float64(delay) * 0.2 * (0.5 - float64(time.Now().UnixNano()%1000)/1000.0))
		select {
		case <-time.After(delay + jitter):
		case <-ctx.Done():
			return nil, ctx.Err()
		}

		// Reset Body cho các request POST/PUT
		if req.GetBody != nil {
			req.Body, _ = req.GetBody()
		}
	}

	// Wrap lỗi mạng
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return nil, errors.New(errors.ErrTypeTimeout, "request timed out", err)
		}
		return nil, errors.New(errors.ErrTypeNetwork, "network error", err)
	}

	// Trả về nil kèm lỗi cuối cùng (Tránh Panic)
	return nil, err
}
