package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
	"golang.org/x/time/rate"
)

// customPayloadEncode mã hóa chuẩn HTTP nhưng giữ nguyên vũ khí SQLi/XSS
func customPayloadEncodeXSS(payload string) string {
	safe := url.QueryEscape(payload)
	safe = strings.ReplaceAll(safe, "%27", "'")  // Nháy đơn
	safe = strings.ReplaceAll(safe, "%22", "\"") // Nháy kép
	safe = strings.ReplaceAll(safe, "%3C", "<")  // Mở thẻ HTML
	safe = strings.ReplaceAll(safe, "%3E", ">")  // Đóng thẻ HTML
	safe = strings.ReplaceAll(safe, "%3B", ";")  // Dấu chấm phẩy
	safe = strings.ReplaceAll(safe, "%2D", "-")  // Dấu trừ
	return safe
}

func CheckXSS(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, limiter *rate.Limiter) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	var mu sync.Mutex // Bắt buộc phải có để chống Data Race khi nhiều luồng cùng ghi lỗi

	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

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
			continue 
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

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	var wg sync.WaitGroup
	// SEMAPHORE: Kìm hãm tốc độ, chỉ cho phép nã tối đa 10 payload XSS cùng lúc
	concurrencyLimit := 2
	sem := make(chan struct{}, concurrencyLimit)

	for paramName, paramValues := range fuzzTargets {
		if len(paramValues) == 0 {
			continue
		}
		originalValue := paramValues[0]

		for _, payload := range rule.Payloads {
			wg.Add(1)

			// Khởi tạo Goroutine nã đạn song song
			go func(pName, origVal, pLoad string) {
				defer wg.Done()
				sem <- struct{}{}        // Chiếm slot
				defer func() { <-sem }() // Quét xong thì nhả slot

				currentFuzz := url.Values{}
				for k, v := range fuzzTargets {
					currentFuzz[k] = v
				}

				currentFuzz.Set(pName, origVal+pLoad)

				var req *http.Request
				var reqErr error

				// CHẾ ĐỘ 1: Bắn Payload qua Body (POST/PUT/PATCH)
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
								parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeXSS(val))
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
							parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeXSS(val))
						}
					}
					uCopy := *u
					uCopy.RawQuery = strings.Join(parts, "&")
					req, reqErr = http.NewRequestWithContext(ctx, ep.Method, uCopy.String(), nil)
				}

				if reqErr != nil {
					return
				}

				req.Header.Set("User-Agent", util.GetRandomUserAgent())
				req.Header.Set("Referer", ep.URL)
				req.Header.Set("Origin", u.Scheme+"://"+u.Host)
				req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")

				for k, v := range cookies {
					req.AddCookie(&http.Cookie{Name: k, Value: v})
				}

				// ENTERPRISE: NẠP ĐẠN TRONG VÒNG LẶP RETRY 
				var resp *http.Response
				var doErr error
				maxRetries := 3

				for attempt := 1; attempt <= maxRetries; attempt++ {
					if limiter != nil {
						_ = limiter.Wait(ctx)
					}

					var req *http.Request
					var reqErr error

					// 1. TẠO REQUEST MỚI Ở MỖI LẦN RETRY (Tránh lỗi Body rỗng của Golang)
					if strings.ToUpper(ep.Method) == "POST" || strings.ToUpper(ep.Method) == "PUT" || strings.ToUpper(ep.Method) == "PATCH" {
						if ep.PayloadFormat == domain.FormatJSON {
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
							var parts []string
							for k, v := range currentFuzz {
								for _, val := range v {
									// CHÚ Ý: Ở file sqli.go thì dùng customPayloadEncodeSQLi(val)
									parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeXSS(val))
								}
							}
							rawBody := strings.Join(parts, "&")
							req, reqErr = http.NewRequestWithContext(ctx, ep.Method, ep.URL, strings.NewReader(rawBody))
							if reqErr == nil {
								req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
							}
						}
					} else {
						var parts []string
						for k, v := range currentFuzz {
							for _, val := range v {
								// CHÚ Ý: Ở file sqli.go thì dùng customPayloadEncodeSQLi(val)
								parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeXSS(val))
							}
						}
						uCopy := *u
						uCopy.RawQuery = strings.Join(parts, "&")
						req, reqErr = http.NewRequestWithContext(ctx, ep.Method, uCopy.String(), nil)
					}

					if reqErr != nil {
						return // Lỗi tạo Request thì thoát luồng này
					}

					// 2. GẮN HEADER & COOKIES
					req.Header.Set("User-Agent", util.GetRandomUserAgent())
					req.Header.Set("Referer", ep.URL)
					req.Header.Set("Origin", u.Scheme+"://"+u.Host)
					req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
					for k, v := range cookies {
						req.AddCookie(&http.Cookie{Name: k, Value: v})
					}

					// 3. BẮN PAYLOAD
					// (Lưu ý: File sqli.go cần có thêm biến start := time.Now() và duration = time.Since(start) ở đây)
					resp, doErr = client.Do(req)

					if doErr == nil {
						break // Server phản hồi thành công -> Thoát vòng lặp Retry
					}

					if attempt == maxRetries {
						return // Hết 3 lần cứu viện vẫn xịt -> Bỏ cuộc
					}
					time.Sleep(2 * time.Second) // Server lag, đợi 2 giây rồi bắn lại
				}

				// 4. Đọc kết quả lại
				bodyBytes, ioErr := io.ReadAll(resp.Body)
				resp.Body.Close()
				if ioErr != nil {
					return
				}

				bodyStr := string(bodyBytes)

				mu.Lock() // Khóa Mutex an toàn
				// 1. Phản xạ nguyên thủy (Trình duyệt sẽ thực thi mã độc -> XSS Thật)
				if strings.Contains(bodyStr, pLoad) {
					vulns = append(vulns, domain.Vulnerability{
						ID:        uuid.New(),
						ScanID:    scanID,
						Type:      rule.Type,
						CWE:       rule.CWE,
						Severity:  rule.Severity,
						URL:       ep.URL,
						Parameter: pName,
						Payload:   pLoad,
						Evidence:  "Method: " + strings.ToUpper(ep.Method) + " | Phản xạ HTML nguyên bản (Thực thi mã độc thành công)",
						CreatedAt: time.Now(),
					})
				} else {
					// 2. Phản xạ đã bị mã hóa (Trình duyệt chỉ in ra chữ, không thực thi -> False Positive)
					unescapedBody := html.UnescapeString(bodyStr)
					if strings.Contains(unescapedBody, pLoad) {
						vulns = append(vulns, domain.Vulnerability{
							ID:        uuid.New(),
							ScanID:    scanID,
							Type:      "xss-reflected-sanitized",
							CWE:       "CWE-79",
							Severity:  "Info",
							URL:       ep.URL,
							Parameter: pName,
							Payload:   pLoad,
							Evidence:  "Method: " + strings.ToUpper(ep.Method) + " | Dữ liệu có phản xạ nhưng Server đã encode HTML Entities an toàn.",
							CreatedAt: time.Now(),
						})
					}
				}
				mu.Unlock() // Mở khóa Mutex sau khi xong việc
			}(paramName, originalValue, payload)
		}
	}

	wg.Wait() // Chờ dàn Goroutine bắn xong thì gom kết quả
	return vulns
}
