package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
	"go.uber.org/zap"
	nethtml "golang.org/x/net/html"
	"golang.org/x/time/rate"
)

type XSSContext struct {
	Type      string // "text", "attribute", "script", "event", "comment", "unknown"
	IsEscaped bool
	Reflected bool
	InSafeTag bool // textarea, title, style, noscript...
}

// analyzeReflection sử dụng HTML Tokenizer để xác định chính xác ngữ cảnh mà chuỗi Probe xuất hiện.
func analyzeReflection(body, probe string) XSSContext {
	res := XSSContext{Type: "unknown", Reflected: false, IsEscaped: false, InSafeTag: false}
	
	// Kiểm tra xem Probe có xuất hiện thô hay không
	if strings.Contains(body, probe) {
		res.Reflected = true
	} else {
		// Kiểm tra xem có bị Escape không (chỉ check < và >)
		escapedProbe := html.EscapeString(probe)
		if strings.Contains(body, escapedProbe) {
			res.Reflected = true
			res.IsEscaped = true
		}
	}

	if !res.Reflected {
		return res
	}

	// [LAYER 2: JSON Support]
	// Nếu body bắt đầu bằng { hoặc [ thì có khả năng là JSON
	trimmedBody := strings.TrimSpace(body)
	if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
		res.Type = "json"
		return res
	}

	tokenizer := nethtml.NewTokenizer(strings.NewReader(body))
	stack := []string{} // Theo dõi tag hiện tại

	for {
		tokenType := tokenizer.Next()
		if tokenType == nethtml.ErrorToken {
			break
		}

		token := tokenizer.Token()

		switch tokenType {
		case nethtml.StartTagToken:
			stack = append(stack, token.Data)
			
			// Kiểm tra các Attributes
			for _, attr := range token.Attr {
				if strings.Contains(attr.Val, probe) {
					res.Reflected = true
					// Kiểm tra xem có phải Event Handler không (onclick, onmouseover...)
					if strings.HasPrefix(strings.ToLower(attr.Key), "on") {
						res.Type = "event"
						return res
					}
					res.Type = "attribute"
					return res
				}
			}

		case nethtml.EndTagToken:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}

		case nethtml.TextToken:
			if strings.Contains(token.Data, probe) {
				res.Reflected = true
				
				// Kiểm tra tag cha
				parent := ""
				if len(stack) > 0 {
					parent = strings.ToLower(stack[len(stack)-1])
				}

				if parent == "script" {
					res.Type = "script"
					return res
				}

				// Check safe tags
				safeTags := map[string]bool{"textarea": true, "title": true, "style": true, "noscript": true, "xmp": true}
				if safeTags[parent] {
					res.InSafeTag = true
				}

				res.Type = "text"
				return res
			}
		case nethtml.CommentToken:
			if strings.Contains(token.Data, probe) {
				res.Reflected = true
				res.Type = "comment"
				return res
			}
		}
	}

	return res
}

// generateSmartPayloads tạo danh sách payload tối ưu nhất cho ngữ cảnh hiện tại (Layer 2)
func generateSmartPayloads(xssCtx XSSContext, originalPayloads []string, maxCount int, encoders []string, antiContexts []string) []string {
	// [FEATURE] Anti-Context Check
	for _, ac := range antiContexts {
		if strings.EqualFold(xssCtx.Type, ac) {
			return nil
		}
	}

	var smart []string
	
	// 1. Thêm các payloads đặc chủng (Hardcoded breakout)
	switch xssCtx.Type {
	case "attribute":
		smart = append(smart, "\"><script>alert(1)</script>", "'><script>alert(1)</script>", "\" onmouseover=\"alert(1)", "' onmouseover='alert(1)")
	case "event":
		smart = append(smart, "alert(1)", "confirm(1)")
	case "script":
		smart = append(smart, "';alert(1)//", "\");alert(1)//", "`-alert(1)-`")
	case "text":
		smart = append(smart, "<script>alert(1)</script>", "<svg/onload=alert(1)>", "<img src=x onerror=alert(1)>")
	}

	// 2. Thêm payloads từ Rule (đã được xử lý bởi Encoders)
	for _, p := range originalPayloads {
		smart = append(smart, ApplyEncoders(p, encoders))
	}

	// Trả về tối đa maxCount payload
	if len(smart) > maxCount && maxCount > 0 {
		return smart[:maxCount]
	}
	return smart
}

// calculateConfidence tính toán độ tin cậy của phát hiện (Layer 2)
func calculateConfidence(xssCtx XSSContext, isEscaped bool) float64 {
	score := 0.8 // Mặc định
	
	if isEscaped {
		return 0.1 // Rất thấp nếu bị escape
	}
	
	switch xssCtx.Type {
	case "event", "script":
		score = 1.0 // Chắc chắn thực thi
	case "attribute":
		score = 0.9 // Khả năng cao breakout thành công
	case "text":
		if xssCtx.InSafeTag {
			score = 0.2 // Nằm trong textarea... ít nguy hiểm
		} else {
			score = 0.85
		}
	case "json":
		score = 0.4 // Thường cần thêm bước để thực thi
	}
	
	return score
}


var xssBlacklistRegex = regexp.MustCompile(`(?i)\b(password|pass|pwd|token|csrf|email|logout)\b`)

// customPayloadEncodeXSS thực hiện mã hóa Payload XSS dựa trên ngữ cảnh (Context-Aware)
func customPayloadEncodeXSS(payload string) string {
	return url.QueryEscape(payload)
}

func CheckXSS(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, opts ScanOptions, limiter *rate.Limiter, l *zap.Logger) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	var mu sync.Mutex
	headerTargets := []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Client-IP", "X-Real-IP"}

	if l == nil {
		l = logger.Log
	}

	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

	baseURL := u.Scheme + "://" + u.Host + u.Path

	fuzzTargets := url.Values{}
	if ep.Method == "GET" {
		fuzzTargets = u.Query()
	} else {
		// Dùng ParamData cho POST/JSON/Form
		for k, v := range ep.ParamData {
			fuzzTargets.Add(k, v)
		}
	}

	allCookies := make(map[string]string)
	for k, v := range cookies {
		allCookies[k] = v
	}
	for k, v := range ep.Cookies {
		allCookies[k] = v
	}

	client := httpclient.GlobalClient
	
	// --- [PHASE 0: BASELINE MEASUREMENT] ---
	var baselineBodyLen int
	var baselineStatusCode int
	
	baseReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
	if baseReq != nil {
		setupXSSRequest(baseReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)
		respB, errB := doRequestWithRetry(ctx, client, baseReq, limiter)
		if errB == nil && respB != nil {
			baselineStatusCode = respB.StatusCode
			bBytes, _ := io.ReadAll(respB.Body)
			baselineBodyLen = len(bBytes)
			respB.Body.Close()
		}
	}

	if baselineStatusCode != 200 && baselineStatusCode != 0 {
		l.Debug("XSS skipping endpoint due to non-200 baseline", zap.String("url", baseURL), zap.Int("status", baselineStatusCode))
		// return vulns // Don't return, XSS might still work on error pages
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	// --- [PHASE 1: URL/BODY PARAMETER FUZZING] ---
	type bestVuln struct {
		confidence float64
		vuln       domain.Vulnerability
	}
	bestVulns := make(map[string]*bestVuln)

	for paramName, paramValues := range fuzzTargets {
		if ctx.Err() != nil {
			goto WaitAndReturn
		}
		if len(paramValues) == 0 {
			continue
		}
		
		// [LAYER 1: PROBE & CONTEXT DETECTION]
		probe := "AGPROBE_" + uuid.New().String()[:8] + "<>\"'"
		
		var xssCtx XSSContext
		{
			reqP, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
			pValues := url.Values{}
			for k, v := range fuzzTargets {
				if k == paramName {
					pValues.Set(k, probe)
				} else {
					pValues.Set(k, v[0])
				}
			}
			setupXSSRequest(reqP, ep.Method, pValues, ep.PayloadFormat, allCookies, u)
			respP, errP := doRequestWithRetry(ctx, client, reqP, limiter)
			if errP == nil {
				pBody, _ := io.ReadAll(respP.Body)
				respP.Body.Close()
				xssCtx = analyzeReflection(string(pBody), probe)
			}
		}

		if !xssCtx.Reflected {
			continue
		}

		// [LAYER 2: SMART PAYLOAD GENERATION]
		activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, opts.MaxPayloads, rule.Encoders, rule.AntiContexts)

		for _, pLoad := range activePayloads {
			if ctx.Err() != nil {
				goto WaitAndReturn
			}

			// OPTIMIZATION: Nếu đã tìm thấy lỗ hổng 1.0 (script/event), skip payload còn lại
			mu.Lock()
			if bv, exists := bestVulns[paramName]; exists && bv.confidence >= 1.0 {
				mu.Unlock()
				continue
			}
			mu.Unlock()

			fuzzVariants := GenerateFuzzValues(paramValues[0], pLoad, opts.Strategy)
			for _, fVal := range fuzzVariants {
				if ctx.Err() != nil {
					goto WaitAndReturn
				}
				wg.Add(1)
				go func(pName, finalValue, payload string, currentCtx XSSContext) {
					defer wg.Done()
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					defer func() { <-sem }()

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					pValues := url.Values{}
					for k, v := range fuzzTargets {
						if k == pName {
							pValues.Set(k, finalValue)
						} else {
							pValues.Set(k, v[0])
						}
					}
					setupXSSRequest(req, ep.Method, pValues, ep.PayloadFormat, allCookies, u)

					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					contentType := strings.ToLower(resp.Header.Get("Content-Type"))
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					isVuln := false
					evidence := ""
					severity := rule.Severity
					confidence := 0.0

					if strings.Contains(contentType, "text/html") || strings.Contains(contentType, "xml") || contentType == "" || strings.Contains(contentType, "json") {
						lowerBody := strings.ToLower(bodyStr)
						lowerPayload := strings.ToLower(payload)

						if strings.Contains(lowerBody, lowerPayload) {
							if !currentCtx.InSafeTag || strings.Contains(lowerPayload, "</") {
								isVuln = true
								confidence = calculateConfidence(currentCtx, currentCtx.IsEscaped)
								evidence = fmt.Sprintf("[Confidence: %.2f] Reflected XSS on Page (%s)", confidence, currentCtx.Type)
								if currentCtx.Type == "event" {
									severity = "Critical"
								} else if currentCtx.Type == "script" {
									severity = "High"
								}
							}
						}

						// [LAYER 2.3: DIFFERENTIAL ANALYSIS FOR XSS]
						if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 && opts.DifferentialThreshold > 0 {
							diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
							minDelta := 10.0
							if opts.DifferentialThreshold < 0.05 { minDelta = 5.0 }
							
							if diff > float64(baselineBodyLen)*opts.DifferentialThreshold || (baselineBodyLen < 200 && diff > minDelta) {
								isVuln = true
								confidence = 0.50
								evidence = fmt.Sprintf("[Confidence: 0.50] Differential Anomaly Detected via Parameter")
							}
						}
					}

					if isVuln {
						mu.Lock()
						existing, exists := bestVulns[pName]
						if !exists || confidence > existing.confidence {
							bestVulns[pName] = &bestVuln{
								confidence: confidence,
								vuln: domain.Vulnerability{
									ID:         uuid.New(),
									ScanID:     scanID,
									Type:       rule.Type,
									CWE:        rule.CWE,
									Severity:   severity,
									Confidence: confidence,
									Context:    currentCtx.Type,
									URL:        ep.URL,
									Parameter:  pName,
									Payload:    payload,
									Evidence:   fmt.Sprintf("Reflected in %s context: %s", currentCtx.Type, evidence),
									CreatedAt:  time.Now(),
								},
							}
						}
						mu.Unlock()
					}
				}(paramName, fVal, pLoad, xssCtx)
			}
		}
	}

	// --- [PHASE 2: COOKIE FUZZING] ---
	for cookieName, cookieValue := range allCookies {
		if ctx.Err() != nil {
			goto WaitAndReturn
		}
		if xssBlacklistRegex.MatchString(cookieName) {
			continue
		}

		probe := "AGPROBE_COOKIE_" + uuid.New().String()[:8] + "<>\"'"
		var xssCtx XSSContext
		{
			reqP, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
			fuzzCookies := make(map[string]string)
			for k, v := range allCookies {
				fuzzCookies[k] = v
			}
			fuzzCookies[cookieName] = probe
			setupXSSRequest(reqP, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u)
			respP, errP := doRequestWithRetry(ctx, client, reqP, limiter)
			if errP == nil {
				pBody, _ := io.ReadAll(respP.Body)
				respP.Body.Close()
				xssCtx = analyzeReflection(string(pBody), probe)
			}
		}

		if !xssCtx.Reflected {
			continue
		}

		activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, opts.MaxPayloads, rule.Encoders, rule.AntiContexts)

		for _, pLoad := range activePayloads {
			if ctx.Err() != nil {
				goto WaitAndReturn
			}

			key := cookieName + "_cookie"
			mu.Lock()
			if bv, exists := bestVulns[key]; exists && bv.confidence >= 1.0 {
				mu.Unlock()
				continue
			}
			mu.Unlock()

			fuzzVariants := GenerateFuzzValues(cookieValue, pLoad, opts.Strategy)
			for _, fVal := range fuzzVariants {
				if ctx.Err() != nil {
					goto WaitAndReturn
				}
				wg.Add(1)
				go func(cName, finalValue, payload string, currentCtx XSSContext) {
					defer wg.Done()
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					defer func() { <-sem }()

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					fuzzCookies := make(map[string]string)
					for k, v := range allCookies {
						fuzzCookies[k] = v
					}
					fuzzCookies[cName] = finalValue
					setupXSSRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u)

					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					contentType := strings.ToLower(resp.Header.Get("Content-Type"))
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					isVuln := false
					evidence := ""
					severity := rule.Severity
					confidence := 0.0

					if strings.Contains(contentType, "text/html") || strings.Contains(contentType, "xml") || contentType == "" || strings.Contains(contentType, "json") {
						lowerBody := strings.ToLower(bodyStr)
						lowerPayload := strings.ToLower(payload)

						if strings.Contains(lowerBody, lowerPayload) {
							if !currentCtx.InSafeTag || strings.Contains(lowerPayload, "</") {
								isVuln = true
								confidence = calculateConfidence(currentCtx, currentCtx.IsEscaped)
								evidence = fmt.Sprintf("[Confidence: %.2f] Reflected XSS via Cookie (%s)", confidence, currentCtx.Type)
								if currentCtx.Type == "event" {
									severity = "Critical"
								}
							}
						}

						// [LAYER 2.3: DIFFERENTIAL ANALYSIS FOR XSS]
						if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 && opts.DifferentialThreshold > 0 {
							diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
							minDelta := 10.0
							if opts.DifferentialThreshold < 0.05 { minDelta = 5.0 }
							
							if diff > float64(baselineBodyLen)*opts.DifferentialThreshold || (baselineBodyLen < 200 && diff > minDelta) {
								isVuln = true
								confidence = 0.50
								evidence = fmt.Sprintf("[Confidence: 0.50] Differential Anomaly Detected via Cookie")
							}
						}
					}

					if isVuln {
						mu.Lock()
						key := cName + "_cookie"
						existing, exists := bestVulns[key]
						if !exists || confidence > existing.confidence {
							bestVulns[key] = &bestVuln{
								confidence: confidence,
								vuln: domain.Vulnerability{
									ID: uuid.New(), ScanID: scanID, Type: rule.Type, CWE: rule.CWE,
									Severity: severity, Confidence: confidence, Context: currentCtx.Type,
									URL: ep.URL, Parameter: cName + " (Cookie)",
									Payload: payload, Evidence: evidence, CreatedAt: time.Now(),
								},
							}
						}
						mu.Unlock()
					}
				}(cookieName, fVal, pLoad, xssCtx)
			}
		}
	}

	// --- [PHASE 3: HEADER FUZZING] ---
	for _, hName := range headerTargets {
		if ctx.Err() != nil {
			goto WaitAndReturn
		}

		probe := "AGPROBE_HEADER_" + uuid.New().String()[:8] + "<>\"'"
		var xssCtx XSSContext
		{
			reqP, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
			setupXSSRequest(reqP, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)
			reqP.Header.Set(hName, probe)
			respP, errP := doRequestWithRetry(ctx, client, reqP, limiter)
			if errP == nil {
				pBody, _ := io.ReadAll(respP.Body)
				respP.Body.Close()
				xssCtx = analyzeReflection(string(pBody), probe)
			}
		}

		if !xssCtx.Reflected {
			continue
		}

		activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, opts.MaxPayloads, rule.Encoders, rule.AntiContexts)

		for _, pLoad := range activePayloads {
			if ctx.Err() != nil {
				goto WaitAndReturn
			}

			key := hName + "_header"
			mu.Lock()
			if bv, exists := bestVulns[key]; exists && bv.confidence >= 1.0 {
				mu.Unlock()
				continue
			}
			mu.Unlock()

			fuzzVariants := GenerateFuzzValues("SafeText", pLoad, opts.Strategy)
			for _, fVal := range fuzzVariants {
				if ctx.Err() != nil {
					goto WaitAndReturn
				}
				wg.Add(1)
				go func(hName, finalValue, payload string, currentCtx XSSContext) {
					defer wg.Done()
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					defer func() { <-sem }()

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					setupXSSRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)
					req.Header.Set(hName, finalValue)

					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					contentType := strings.ToLower(resp.Header.Get("Content-Type"))
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					isVuln := false
					evidence := ""
					severity := rule.Severity
					confidence := 0.0

					if strings.Contains(contentType, "text/html") || strings.Contains(contentType, "xml") || contentType == "" || strings.Contains(contentType, "json") {
						lowerBody := strings.ToLower(bodyStr)
						lowerPayload := strings.ToLower(payload)

						if strings.Contains(lowerBody, lowerPayload) {
							if !currentCtx.InSafeTag || strings.Contains(lowerPayload, "</") {
								isVuln = true
								confidence = calculateConfidence(currentCtx, currentCtx.IsEscaped)
								evidence = fmt.Sprintf("[Confidence: %.2f] Reflected XSS via Header (%s)", confidence, currentCtx.Type)
								if currentCtx.Type == "event" {
									severity = "Critical"
								}
							}
						}

						// [LAYER 2.3: DIFFERENTIAL ANALYSIS FOR XSS]
						if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 && opts.DifferentialThreshold > 0 {
							diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
							minDelta := 10.0
							if opts.DifferentialThreshold < 0.05 { minDelta = 5.0 }
							
							if diff > float64(baselineBodyLen)*opts.DifferentialThreshold || (baselineBodyLen < 200 && diff > minDelta) {
								isVuln = true
								confidence = 0.50
								evidence = fmt.Sprintf("[Confidence: 0.50] Differential Anomaly Detected via Header")
							}
						}
					}

					if isVuln {
						mu.Lock()
						key := hName + "_header"
						existing, exists := bestVulns[key]
						if !exists || confidence > existing.confidence {
							bestVulns[key] = &bestVuln{
								confidence: confidence,
								vuln: domain.Vulnerability{
									ID: uuid.New(), ScanID: scanID, Type: rule.Type, CWE: rule.CWE,
									Severity: severity, Confidence: confidence, Context: currentCtx.Type,
									URL: ep.URL, Parameter: hName + " (Header)",
									Payload: payload, Evidence: evidence, CreatedAt: time.Now(),
								},
							}
						}
						mu.Unlock()
					}
				}(hName, fVal, pLoad, xssCtx)
			}
		}
	}

WaitAndReturn:
	wg.Wait()
	for _, bv := range bestVulns {
		vulns = append(vulns, bv.vuln)
	}
	return vulns
}

func setupXSSRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL) {
	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	req.Header.Set("Connection", "close")
	req.Header.Set("Referer", u.String())
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	var cookieParts []string
	for k, v := range cookies {
		cookieParts = append(cookieParts, k+"="+v)
	}
	if len(cookieParts) > 0 {
		req.Header.Set("Cookie", strings.Join(cookieParts, "; "))
	}

	if strings.ToUpper(method) == "GET" {
		var parts []string
		for k, v := range params {
			parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeXSS(v[0]))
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
				parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeXSS(v[0]))
			}
			bodyStr := strings.Join(parts, "&")
			req.Body = io.NopCloser(strings.NewReader(bodyStr))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(bodyStr)), nil }
			req.ContentLength = int64(len(bodyStr))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
}
