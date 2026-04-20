package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/time/rate"
)

// customPayloadEncodeSQLi mã hóa chuẩn HTTP nhưng giữ nguyên vũ khí SQLi/XSS
func customPayloadEncodeSQLi(payload string) string {
	safe := url.QueryEscape(payload)
	safe = strings.ReplaceAll(safe, "%27", "'")  // Nháy đơn
	safe = strings.ReplaceAll(safe, "%22", "\"") // Nháy kép
	safe = strings.ReplaceAll(safe, "%3C", "<")  // Mở thẻ HTML
	safe = strings.ReplaceAll(safe, "%3E", ">")  // Đóng thẻ HTML
	safe = strings.ReplaceAll(safe, "%3B", ";")  // Dấu chấm phẩy
	safe = strings.ReplaceAll(safe, "%2D", "-")  // Dấu trừ
	return safe
}

func CheckSQLInjection(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, limiter *rate.Limiter) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	var mu sync.Mutex // Khoá an toàn khi nhiều Goroutine cùng lúc phát hiện lỗi

	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

	// 1. TẠO TẬP HỢP THAM SỐ (Hợp nhất từ đa nguồn)
	fuzzTargets := url.Values{}

	for k, v := range u.Query() {
		fuzzTargets[k] = v
	}

	// BẢN VÁ ENTERPRISE: Heuristic Parameter Filtering (Chống tự hủy)
	// Danh sách các từ khóa "cấm kỵ" không bao giờ được phép Fuzzing để bảo vệ trạng thái hệ thống
	blacklistParams := []string{"password", "pass", "pwd", "token", "csrf", "email", "logout"}

	for _, paramName := range ep.Params {
		lowerParam := strings.ToLower(paramName)
		isBlacklisted := false

		// Kiểm tra xem tên tham số có chứa từ khóa cấm kỵ không
		for _, b := range blacklistParams {
			if strings.Contains(lowerParam, b) {
				isBlacklisted = true
				break
			}
		}

		if isBlacklisted {
			// logger.Log.Debug("Bỏ qua tham số nhạy cảm để bảo vệ hệ thống", zap.String("param", paramName))
			continue // không truyền vào tham số
		}

		if _, exists := fuzzTargets[paramName]; !exists {
			if lowerParam == "submit" {
				fuzzTargets.Set(paramName, "Submit")
			} else {
				fuzzTargets.Set(paramName, "1")
			}
		}
	}

	if len(fuzzTargets) == 0 && rule.FuzzParams != nil {
		for k, v := range rule.FuzzParams {
			fuzzTargets.Set(k, v)
		}
	}

	// client := &http.Client{
	// 	// Nâng Timeout lên 15s để đủ thời gian bắt Time-based SQLi
	// 	Timeout: 15 * time.Second,
	// 	CheckRedirect: func(req *http.Request, via []*http.Request) error {
	// 		return http.ErrUseLastResponse
	// 	},
	// 	// Không Transport ở đây nữa, Golang sẽ tự lấy Global Transport đã cấu hình ở main.go
	// }
	client := httpclient.GlobalClient
	var wg sync.WaitGroup
	// SEMAPHORE: Giới hạn tối đa 10 luồng bắn payload cùng lúc cho Endpoint này
	concurrencyLimit := 2
	sem := make(chan struct{}, concurrencyLimit)

	// 2. TIẾN HÀNH FUZZING TỪNG THAM SỐ BẰNG ĐA LUỒNG
	for paramName, paramValues := range fuzzTargets {
		if len(paramValues) == 0 {
			continue
		}
		originalValue := paramValues[0]

		for _, payload := range rule.Payloads {
			wg.Add(1)

			// Đẩy vào Goroutine (Bắn song song)
			go func(pName, origVal, pLoad string) {
				defer wg.Done()
				sem <- struct{}{}        // Chiếm 1 slot luồng (Nếu đầy 10 thì đứng chờ)
				defer func() { <-sem }() // Quét xong thì nhả slot ra cho luồng khác chạy

				currentFuzz := url.Values{}
				for k, v := range fuzzTargets {
					currentFuzz[k] = v
				}

				// Tiêm Payload
				currentFuzz.Set(pName, origVal+pLoad)

				// ENTERPRISE: NẠP ĐẠN TRONG VÒNG LẶP RETRY
				var resp *http.Response
				var doErr error
				var duration time.Duration // KHAI BÁO BIẾN DURATION Ở ĐÂY ĐỂ TRÁNH LỖI UNDEFINED
				maxRetries := 3

				for attempt := 1; attempt <= maxRetries; attempt++ {
					if limiter != nil {
						_ = limiter.Wait(ctx)
					}

					var req *http.Request
					var reqErr error

					if strings.ToUpper(ep.Method) == "POST" || strings.ToUpper(ep.Method) == "PUT" || strings.ToUpper(ep.Method) == "PATCH" {
						if ep.PayloadFormat == domain.FormatJSON {
							// 1.1: Bắn đạn JSON (Dành cho API RESTful)
							jsonBodyMap := make(map[string]string)
							for k, v := range currentFuzz {
								if len(v) > 0 {
									jsonBodyMap[k] = v[0]
								}
							}
							jsonBytes, _ := json.Marshal(jsonBodyMap)
							req, reqErr = http.NewRequestWithContext(ctx, ep.Method, ep.URL, bytes.NewReader(jsonBytes))
							if reqErr == nil {
								req.Header.Set("Content-Type", "application/json")
							}

						} else {
							// 1.2: Bắn đạn Form (Dành cho Web truyền thống)
							var parts []string
							for k, v := range currentFuzz {
								for _, val := range v {
									parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeSQLi(val))
								}
							}
							rawBody := strings.Join(parts, "&")
							req, reqErr = http.NewRequestWithContext(ctx, ep.Method, ep.URL, strings.NewReader(rawBody))
							if reqErr == nil {
								req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
							}
						}
					} else {
						// CHẾ ĐỘ 2: Bắn Payload qua Query String (GET/DELETE)
						var parts []string
						for k, v := range currentFuzz {
							for _, val := range v {
								parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeSQLi(val))
							}
						}
						uCopy := *u
						uCopy.RawQuery = strings.Join(parts, "&")
						req, reqErr = http.NewRequestWithContext(ctx, ep.Method, uCopy.String(), nil)
					}

					if reqErr != nil {
						return
					}

					// BỔ SUNG CÁC HEADER CHỐNG CHẶN
					req.Header.Set("User-Agent", util.GetRandomUserAgent())
					req.Header.Set("Referer", ep.URL)
					req.Header.Set("Origin", u.Scheme+"://"+u.Host)
					req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")

					for k, v := range cookies {
						req.AddCookie(&http.Cookie{Name: k, Value: v})
					}

					start := time.Now()
					resp, doErr = client.Do(req)
					duration = time.Since(start) // Ghi nhận duration ở đây

					if doErr == nil {
						break // Trúng đích thì thoát vòng lặp Retry
					}

					if attempt == maxRetries {
						return // Xịt 3 lần thì bỏ cuộc
					}
					time.Sleep(2 * time.Second) // Server lag thì đợi 2 giây
				}

				bodyBytes, ioErr := io.ReadAll(resp.Body)
				resp.Body.Close()
				if ioErr != nil {
					return
				}

				bodyString := string(bodyBytes)
				isVulnerable := false
				evidenceStr := ""

				// LOGIC 1: Phát hiện Time-based SQLi (Độ trễ phản hồi > 1.5 giây - đã giảm từ 4.5s)
				if duration > 1500*time.Millisecond && (strings.Contains(strings.ToUpper(pLoad), "SLEEP") || strings.Contains(strings.ToUpper(pLoad), "WAITFOR") || strings.Contains(strings.ToUpper(pLoad), "DELAY")) {
					isVulnerable = true
					evidenceStr = "Method: " + strings.ToUpper(ep.Method) + " | Time-based SQLi phát hiện (Độ trễ: " + duration.String() + ")"
				}

				// LOGIC 2: Phát hiện Error-based SQLi (Dựa trên Signature)
				if !isVulnerable {
					for _, signature := range rule.Signatures {
						if strings.Contains(bodyString, signature) {
							isVulnerable = true
							evidenceStr = "Method: " + strings.ToUpper(ep.Method) + " | Dấu hiệu: " + signature
							break
						}
					}
				}

				if strings.Contains(ep.URL, "sqli") {
					snippet := bodyString
					if len(bodyString) > 200 {
						snippet = bodyString[:200]
					}
					logger.Log.Debug("SQLi Fuzzer: Response từ DVWA", zap.String("payload", pLoad), zap.String("snippet", snippet))
				}

				// Nếu có lỗi, ghi vào mảng (Sử dụng Mutex để chống xung đột bộ nhớ)
				if isVulnerable {
					mu.Lock()
					vulns = append(vulns, domain.Vulnerability{
						ID:        uuid.New(),
						ScanID:    scanID,
						Type:      rule.Type,
						CWE:       rule.CWE,
						Severity:  rule.Severity,
						URL:       ep.URL,
						Parameter: pName,
						Payload:   pLoad,
						Evidence:  evidenceStr,
						CreatedAt: time.Now(),
					})
					mu.Unlock()
				}
			}(paramName, originalValue, payload)
		}
	}

	wg.Wait() // Đứng chờ tất cả các luồng đạn bắn xong thì mới trả kết quả về cho Engine
	return vulns
}
