package scanner

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
)

func CheckSQLInjection(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

	// 1. TẠO TẬP HỢP THAM SỐ (Hợp nhất từ đa nguồn)
	fuzzTargets := url.Values{}

	// Nguồn A: Các tham số đã có sẵn trên URL (Query String)
	for k, v := range u.Query() {
		fuzzTargets[k] = v
	}

	// Nguồn B: Các tham số bóc tách được từ Form HTML
	for _, paramName := range ep.Params {
		if _, exists := fuzzTargets[paramName]; !exists {
			if strings.ToLower(paramName) == "submit" {
				fuzzTargets.Set(paramName, "Submit") // Truyền đúng giá trị để vượt qua hàm isset()
			} else {
				fuzzTargets.Set(paramName, "1") // Dùng số 1 để bypass Type Validation
			}
		}
	}
	// Nguồn C (Fallback): Lấy tham số dự đoán từ JSON nếu URL và Form đều trống
	if len(fuzzTargets) == 0 && rule.FuzzParams != nil {
		for k, v := range rule.FuzzParams {
			fuzzTargets.Set(k, v)
		}
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Không follow redirect để bắt chính xác lỗi tại trang đích
		},
	}

	// 2. TIẾN HÀNH FUZZING TỪNG THAM SỐ
	for paramName, paramValues := range fuzzTargets {
		if len(paramValues) == 0 {
			continue
		}
		originalValue := paramValues[0]

		for _, payload := range rule.Payloads {
			// Copy map để không làm hỏng dữ liệu gốc cho vòng lặp sau
			currentFuzz := url.Values{}
			for k, v := range fuzzTargets {
				currentFuzz[k] = v
			}

			// Tiêm Payload
			currentFuzz.Set(paramName, originalValue+payload)

			// 3. ĐỊNH TUYẾN PHƯƠNG THỨC (GET vs POST)
			var req *http.Request
			if strings.ToUpper(ep.Method) == "POST" {
				// Đóng gói vào Body cho form đăng nhập, submit form...
				req, err = http.NewRequestWithContext(ctx, "POST", ep.URL, strings.NewReader(currentFuzz.Encode()))
				if err == nil {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
			} else {
				// Gắn vào Query String cho GET
				u.RawQuery = currentFuzz.Encode()
				req, err = http.NewRequestWithContext(ctx, "GET", u.String(), nil)
			}

			if err != nil {
				continue
			}

			req.Header.Set("User-Agent", util.GetRandomUserAgent())
			for k, v := range cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			}

			resp, err := client.Do(req)
			if err != nil {
				continue
			}

			bodyBytes, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				continue
			}

			bodyString := string(bodyBytes)

			for _, signature := range rule.Signatures {
				if strings.Contains(bodyString, signature) {
					vulns = append(vulns, domain.Vulnerability{
						ID:        uuid.New(),
						ScanID:    scanID,
						Type:      rule.Type,
						CWE:       rule.CWE,
						Severity:  rule.Severity,
						URL:       ep.URL, // Lưu URL gốc (không kèm chuỗi mã hóa để Report đẹp hơn)
						Parameter: paramName,
						Payload:   payload,
						Evidence:  "Method: " + strings.ToUpper(ep.Method) + " | Dấu hiệu: " + signature,
						CreatedAt: time.Now(),
					})
					break
				}
			}
		}
	}
	return vulns
}
