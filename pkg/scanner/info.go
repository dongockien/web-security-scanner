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
)

func CheckInformationDisclosure(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, limiter Limiter, l *zap.Logger) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	var mu sync.Mutex
	client := httpclient.GlobalClient

	if l == nil {
		l = logger.Log
	}

	baseURL := ep.URL
	u, _ := url.Parse(baseURL)
	allCookies := make(map[string]string)
	for k, v := range cookies {
		allCookies[k] = v
	}
	for k, v := range ep.Cookies {
		allCookies[k] = v
	}

	// [LAYER 1: PASSIVE SCAN (BASELINE)]
	// Reuse centralized request logic
	reqB, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
	// We need to setup the request with baseline params
	pData := url.Values{}
	for k, v := range ep.ParamData {
		pData.Set(k, v)
	}
	setupInfoRequest(reqB, ep.Method, pData, ep.PayloadFormat, allCookies, u)
	
	if limiter != nil {
		_ = limiter.Wait(ctx)
	}
	respB, errB := client.Do(reqB)
	if errB == nil {
		bodyB, _ := httpclient.ReadSafeResponseBody(respB)
		respB.Body.Close()
		bodyStrB := string(bodyB)

		for _, sig := range rule.Signatures {
				if strings.Contains(strings.ToLower(bodyStrB), strings.ToLower(sig)) {
					vulns = append(vulns, domain.Vulnerability{
						ID: uuid.New(), ScanID: scanID, Category: domain.CategoryInfo, Variant: domain.VulnVariant("info-disclosure-passive"), CWE: rule.CWE,
						Severity: "Medium", Confidence: 0.5, Context: "Baseline Reflection",
						URL: ep.URL, Parameter: "N/A (Passive)", Payload: "Baseline",
						Evidence: "Phát hiện dấu hiệu rò rỉ trên trang gốc: " + sig, CreatedAt: time.Now(),
					})
					l.Info("Phát hiện rò rỉ thông tin qua phân tích thụ động (Passive info disclosure found)", zap.String("sig", sig))
					break
				}
		}
	}

	// [LAYER 2: ACTIVE SCAN (FUZZING)]
	// Merge Params and ParamData
	fuzzTargets := url.Values{}
	for k, v := range ep.ParamData {
		fuzzTargets.Add(k, v)
	}
	for _, p := range ep.Params {
		if fuzzTargets.Get(p) == "" {
			fuzzTargets.Add(p, "1")
		}
	}

	if fuzzTargets.Encode() != "" && len(rule.Payloads) > 0 {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 10)

		// [FIX SPAM LOG]: Dùng map cục bộ để chỉ log 1 lần cho mỗi cặp (param, signature)
		var foundMap sync.Map // key: param + sig

		for paramName := range fuzzTargets {
			for _, pLoad := range rule.Payloads {
				wg.Add(1)
				go func(param, payload string) {
					defer wg.Done()
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					defer func() { <-sem }()

					// Prepare fuzzed params
					pValues := url.Values{}
					for k, v := range fuzzTargets {
						pValues.Set(k, v[0])
					}
					pValues.Set(param, payload)

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					setupInfoRequest(req, ep.Method, pValues, ep.PayloadFormat, allCookies, u)

					resp, err := doRequestWithRetry(ctx, client, req, limiter, RetryPolicy{Mode: RetryBestEffort, MaxAttempts: 3})
					if err != nil {
						return
					}

					bodyBytes, _ := httpclient.ReadSafeResponseBody(resp)
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					for _, sig := range rule.Signatures {
						if strings.Contains(strings.ToLower(bodyStr), strings.ToLower(sig)) {
							// Kiểm tra xem đã log lỗi này chưa để tránh spam Terminal
							logKey := param + ":" + sig
							if _, loaded := foundMap.LoadOrStore(logKey, true); !loaded {
								l.Info("Phát hiện rò rỉ thông tin qua phân tích chủ động (Active info disclosure found)", zap.String("param", param), zap.String("sig", sig))
							}

							mu.Lock()
							vulns = append(vulns, domain.Vulnerability{
								ID: uuid.New(), ScanID: scanID, Category: domain.CategoryInfo, Variant: domain.VulnVariant(rule.Type), CWE: rule.CWE,
								Severity: rule.Severity, Confidence: 0.9, Context: "Fuzzed Parameter Reflection",
								URL: ep.URL, Parameter: param, Payload: payload,
								Evidence: "Phát hiện rò rỉ thông tin qua Payload: " + sig, CreatedAt: time.Now(),
							})
							mu.Unlock()
							break
						}
					}
				}(paramName, pLoad)
			}
		}
		wg.Wait()
	}

	return vulns
}

func setupInfoRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL) {
	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	// [BẢN VÁ CRITICAL]: Xóa dòng req.Header.Set("Connection", "close") để cho phép TCP Keep-Alive
	req.Header.Set("Referer", u.String())
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	if strings.ToUpper(method) == "GET" {
		var parts []string
		for k, v := range params {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v[0]))
		}
		req.URL.RawQuery = strings.Join(parts, "&")
	} else {
		if format == domain.FormatJSON {
			m := make(map[string]interface{})
			for k, v := range params {
				m[k] = v[0]
			}
			b, _ := json.Marshal(m)
			req.Body = io.NopCloser(bytes.NewReader(b))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
			req.ContentLength = int64(len(b))
			req.Header.Set("Content-Type", "application/json")
		} else {
			var parts []string
			for k, v := range params {
				parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v[0]))
			}
			bodyStr := strings.Join(parts, "&")
			req.Body = io.NopCloser(strings.NewReader(bodyStr))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(bodyStr)), nil }
			req.ContentLength = int64(len(bodyStr))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
}
