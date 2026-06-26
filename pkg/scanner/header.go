package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
)

func CheckSecurityHeaders(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *HeaderRule) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	client := httpclient.GlobalClient

	// [LAYER 1: ENDPOINT-AWARE REQUEST]
	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

	var req *http.Request
	var body io.Reader
	if strings.ToUpper(ep.Method) != "GET" && ep.ParamData != nil {
		form := url.Values{}
		for k, v := range ep.ParamData {
			form.Set(k, v)
		}
		bodyStr := form.Encode()
		body = strings.NewReader(bodyStr)
		
		var err error
		req, err = http.NewRequestWithContext(ctx, ep.Method, ep.URL, body)
		if err != nil {
			return vulns
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Content-Length", fmt.Sprintf("%d", len(bodyStr)))
	} else {
		var err error
		req, err = http.NewRequestWithContext(ctx, ep.Method, ep.URL, nil)
		if err != nil {
			return vulns
		}
	}

	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	// [BẢN VÁ CRITICAL]: Xóa dòng req.Header.Set("Connection", "close") để cho phép TCP Keep-Alive
	
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for k, v := range ep.Cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	if len(ep.Params) > 0 || ep.ParamData != nil {
		q := u.Query()
		for k, v := range ep.ParamData {
			q.Set(k, v)
		}
		req.URL.RawQuery = q.Encode()
	}

	resp, err := client.Do(req)
	if err != nil {
		return vulns
	}
	defer resp.Body.Close()

	// [PHASE 1: POSITIVE COOKIE ANALYSIS]
	respCookies := resp.Cookies()
	for _, cookie := range respCookies {
		// Check HttpOnly
		if !cookie.HttpOnly {
			vulns = append(vulns, domain.Vulnerability{
				ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("cookie-no-httponly"), CWE: "CWE-1004",
				Severity: "Medium", Confidence: 1.0, Context: "Cookie: " + cookie.Name,
				URL: ep.URL, Evidence: fmt.Sprintf("Cookie '%s' missing HttpOnly flag", cookie.Name),
				CreatedAt: time.Now(),
			})
		}
		// Check Secure
		if !cookie.Secure && strings.HasPrefix(ep.URL, "https") {
			vulns = append(vulns, domain.Vulnerability{
				ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("cookie-no-secure"), CWE: "CWE-614",
				Severity: "Medium", Confidence: 1.0, Context: "Cookie: " + cookie.Name,
				URL: ep.URL, Evidence: fmt.Sprintf("Cookie '%s' missing Secure flag on HTTPS", cookie.Name),
				CreatedAt: time.Now(),
			})
		}
	}

	// [PHASE 2: ENHANCED HEADER ANALYSIS (DATA-DRIVEN POSITIVE MODEL)]
	isHTTPS := strings.HasPrefix(ep.URL, "https")

	if rule != nil && rule.Checks != nil {
		for expectedHeaderName, config := range rule.Checks {
			// HSTS chỉ áp dụng cho giao thức HTTPS
			if strings.EqualFold(expectedHeaderName, "Strict-Transport-Security") && !isHTTPS {
				continue
			}

			// [BẢN VÁ TỬ HUYỆT]: Duyệt thủ công toàn bộ Header map để vét sạch mọi giá trị
			// Chống lại việc Go hoặc Server lưu key không chuẩn (Non-canonical)
			var foundValues []string
			for respHeaderKey, respHeaderVals := range resp.Header {
				if strings.EqualFold(respHeaderKey, expectedHeaderName) {
					foundValues = append(foundValues, respHeaderVals...)
				}
			}
			
			if len(foundValues) == 0 {
				// Báo lỗi Missing Header dựa trên Evidence trong JSON
				vulns = append(vulns, domain.Vulnerability{
					ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("missing-header-" + strings.ToLower(expectedHeaderName)),
					CWE: config.CWE, Severity: rule.Severity, Confidence: 1.0, Context: "Response Header",
					URL: ep.URL, Evidence: fmt.Sprintf("Evidence: %s", config.Evidence),
					CreatedAt: time.Now(),
				})
			} else {
				// Check trùng lặp Header (Lỗi cấu hình server phổ biến)
				if len(foundValues) > 1 {
					vulns = append(vulns, domain.Vulnerability{
						ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("duplicate-header-" + strings.ToLower(expectedHeaderName)),
						CWE: config.CWE, Severity: "Low", Confidence: 1.0, Context: "Response Header",
						URL: ep.URL, Evidence: fmt.Sprintf("Evidence: Multiple %s headers found (Misconfiguration) - Values: %v", expectedHeaderName, foundValues),
						CreatedAt: time.Now(),
					})
				}
				
				// --- [LOGIC XÁC THỰC GIÁ TRỊ (VALUE VALIDATION)] ---
				valLower := strings.ToLower(strings.TrimSpace(foundValues[0]))

				if strings.EqualFold(expectedHeaderName, "X-Frame-Options") {
					if valLower != "deny" && valLower != "sameorigin" {
						vulns = append(vulns, domain.Vulnerability{
							ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("misconfigured-header-xfo"), CWE: "CWE-1021",
							Severity: "Medium", Confidence: 1.0, Context: "Response Header",
							URL: ep.URL, Evidence: fmt.Sprintf("Invalid X-Frame-Options value: '%s'. Expected: DENY or SAMEORIGIN", foundValues[0]),
							CreatedAt: time.Now(),
						})
					}
				} else if strings.EqualFold(expectedHeaderName, "X-Content-Type-Options") {
					if valLower != "nosniff" {
						vulns = append(vulns, domain.Vulnerability{
							ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("misconfigured-header-xcto"), CWE: "CWE-693",
							Severity: "Medium", Confidence: 1.0, Context: "Response Header",
							URL: ep.URL, Evidence: fmt.Sprintf("Invalid X-Content-Type-Options value: '%s'. Expected: nosniff", foundValues[0]),
							CreatedAt: time.Now(),
						})
					}
				} else if strings.EqualFold(expectedHeaderName, "Content-Security-Policy") {
					if strings.Contains(valLower, "'unsafe-inline'") || strings.Contains(valLower, "'unsafe-eval'") {
						vulns = append(vulns, domain.Vulnerability{
							ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("weak-csp"), CWE: "CWE-1021",
							Severity: "Medium", Confidence: 1.0, Context: "Response Header",
							URL: ep.URL, Evidence: fmt.Sprintf("Weak CSP: Contains 'unsafe-inline' or 'unsafe-eval': %s", foundValues[0]),
							CreatedAt: time.Now(),
						})
					}
				} else if strings.EqualFold(expectedHeaderName, "Strict-Transport-Security") {
					if !strings.Contains(valLower, "max-age=") {
						vulns = append(vulns, domain.Vulnerability{
							ID: uuid.New(), ScanID: scanID, Category: domain.CategoryHeader, Variant: domain.VulnVariant("misconfigured-header-hsts"), CWE: "CWE-523",
							Severity: "Medium", Confidence: 1.0, Context: "Response Header",
							URL: ep.URL, Evidence: fmt.Sprintf("HSTS header missing 'max-age' directive: %s", foundValues[0]),
							CreatedAt: time.Now(),
						})
					}
				}
			}
		}
	}
	return vulns
}
