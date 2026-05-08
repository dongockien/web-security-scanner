package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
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

type SQLiContext struct {
	Type              string // "numeric", "string", "unknown"
	Database          string // "mysql", "postgresql", "sqlite", "mssql", "oracle", "unknown"
	VulnerableByProbe bool
	ProbeEvidence     string
}

// detectSQLiContext xác định kiểu dữ liệu của tham số và thực hiện Probe để phát hiện lỗi sớm
func detectSQLiContext(ctx context.Context, client *http.Client, req *http.Request, limiter *rate.Limiter, signatures []string, val string) SQLiContext {
	res := SQLiContext{Type: "string", Database: "unknown", VulnerableByProbe: false}

	// 1. Xác định Numeric/String dựa trên giá trị gốc
	isNumeric := true
	if val == "" { isNumeric = false }
	for _, c := range val {
		if c < '0' || c > '9' {
			isNumeric = false
			break
		}
	}
	if isNumeric {
		res.Type = "numeric"
	}

	// 2. Thực hiện Probe request (Gửi kết hợp '" để tăng tỷ lệ kích hoạt lỗi)
	resp, err := doRequestWithRetry(ctx, client, req, limiter)
	if err == nil {
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		bodyStr := strings.ToLower(string(bodyBytes))

		for _, sig := range signatures {
			if strings.Contains(bodyStr, strings.ToLower(sig)) {
				res.VulnerableByProbe = true
				res.ProbeEvidence = sig
				
				// Infer Database
				lowerSig := strings.ToLower(sig)
				if strings.Contains(lowerSig, "mysql") || strings.Contains(lowerSig, "mariadb") {
					res.Database = "mysql"
				} else if strings.Contains(lowerSig, "postgresql") {
					res.Database = "postgresql"
				} else if strings.Contains(lowerSig, "sqlite") {
					res.Database = "sqlite"
				} else if strings.Contains(lowerSig, "microsoft") || strings.Contains(lowerSig, "sql server") {
					res.Database = "mssql"
				} else if strings.Contains(lowerSig, "oracle") || strings.Contains(lowerSig, "ora-") {
					res.Database = "oracle"
				}
				break
			}
		}
	}

	return res
}

// generateSmartSQLiPayloads tạo danh sách payload tối ưu nhất cho SQLi (Layer 2.3+)
func generateSmartSQLiPayloads(sqliCtx SQLiContext, rawPayloads []string, maxCount int, encoders []string) []string {
	var smart []string
	
	// [FEATURE] Apply Pipeline Encoders from Rule
	processedPayloads := make([]string, len(rawPayloads))
	for i, p := range rawPayloads {
		processedPayloads[i] = ApplyEncoders(p, encoders)
	}

	// 1. Thêm các payloads "đặc sản" dựa trên Database đã detect
	switch sqliCtx.Database {
	case "mysql":
		smart = append(smart, "' OR SLEEP(5)#", "1' OR SLEEP(5)#", "' OR 1=1--")
	case "postgres":
		smart = append(smart, "' OR pg_sleep(5)--", "1' OR pg_sleep(5)--", "'; SELECT pg_sleep(5)--")
	case "mssql":
		smart = append(smart, "' WAITFOR DELAY '0:0:5'--", "'; WAITFOR DELAY '0:0:5'--")
	case "oracle":
		smart = append(smart, "' AND 1=dbms_pipe.receive_message('RDS', 5)--", "dbms_pipe.receive_message('RDS', 5)", "ctxsys.drithsx.sn(1,1)")
	default:
		// Nếu chưa rõ DB, gửi các payload generic phổ biến
		smart = append(smart, "' OR SLEEP(5)#", "' OR pg_sleep(5)--")
	}

	// 2. Tùy biến theo kiểu dữ liệu (Numeric vs String)
	if sqliCtx.Type == "numeric" {
		smart = append(smart, " AND 1=1", " AND 1=2", " OR 1=1")
	} else {
		smart = append(smart, "' OR '1'='1", "'' OR '1'='1", "' AND '1'='2")
	}

	// 3. Kết hợp logic maxCount (Capped at 20 to avoid overload)
	limit := 4
	if maxCount > 5 {
		limit = maxCount
		if limit > 20 { limit = 20 }
	}

	count := 0
	for _, p := range processedPayloads {
		if count >= limit { break }
		
		match := false
		if sqliCtx.Type == "numeric" {
			if !strings.Contains(p, "'") && !strings.Contains(p, "\"") { match = true }
		} else {
			if strings.Contains(p, "'") || strings.Contains(p, "\"") { match = true }
		}

		if match {
			smart = append(smart, p)
			count++
		}
	}
	
	return smart
}

// customPayloadEncodeSQLi mã hóa chuẩn HTTP nhưng vẫn đảm bảo tính tương thích cao (2-in-1)
func customPayloadEncodeSQLi(payload string) string {
	return url.QueryEscape(payload)
}

func CheckSQLInjection(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, opts ScanOptions, limiter *rate.Limiter, l *zap.Logger) []domain.Vulnerability {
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
	// 1. Lấy tham số từ URL gốc
	for k, v := range u.Query() {
		fuzzTargets[k] = v
	}

	// 2. Bổ sung tham số từ ParamData (bao gồm cả Form/POST params)
	if ep.ParamData != nil {
		for k, v := range ep.ParamData {
			if _, exists := fuzzTargets[k]; !exists {
				fuzzTargets.Set(k, v)
			}
		}
	}

	// 4. Hợp nhất Cookies (Ưu tiên Cookies phát hiện từ Crawler)
	allCookies := make(map[string]string)
	for k, v := range cookies {
		allCookies[k] = v
	}
	for k, v := range ep.Cookies {
		allCookies[k] = v
	}

	client := httpclient.GlobalClient

	// --- [PHASE 1: BASELINE MEASUREMENT] ---
	var baselineBodyLen int
	var baselineStatusCode int
	var baselineDuration time.Duration

	baseReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
	if baseReq != nil {
		setupSQLiRequest(baseReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)
		
		startBase := time.Now()
		respB, errB := doRequestWithRetry(ctx, client, baseReq, limiter)
		baselineDuration = time.Since(startBase)

		if errB == nil && respB != nil {
			baselineStatusCode = respB.StatusCode
			bBytes, _ := io.ReadAll(respB.Body)
			baselineBodyLen = len(bBytes)
			respB.Body.Close()
		} else {
			l.Warn("SQLi Baseline FAILED", zap.String("url", baseURL), zap.Error(errB))
		}
	}

	if baselineStatusCode != 200 {
		l.Warn("SQLi skipping endpoint due to non-200 baseline", zap.String("url", baseURL), zap.Int("status", baselineStatusCode))
		return vulns
	}

	l.Debug("SQLi Baseline Result", zap.String("url", baseURL), zap.Int("status", baselineStatusCode), zap.Int("len", baselineBodyLen), zap.Duration("duration", baselineDuration))

	type bestVuln struct {
		confidence float64
		vuln       domain.Vulnerability
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	// bestVulns dùng để lưu lỗ hổng "tốt nhất" (độ tin cậy cao nhất) cho mỗi insertion point
	bestVulns := make(map[string]*bestVuln)

	for paramName, paramValues := range fuzzTargets {
		if ctx.Err() != nil {
			goto WaitAndReturn
		}
		if len(paramValues) == 0 {
			continue
		}
		origVal := paramValues[0]

		// [LAYER 2.1: PROBE & CONTEXT DETECTION]
		probeReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
		pValues := url.Values{}
		for k, v := range fuzzTargets {
			if k == paramName {
				pValues.Set(k, "'\"") // Probe with both quotes
			} else {
				pValues.Set(k, v[0])
			}
		}
		setupSQLiRequest(probeReq, ep.Method, pValues, ep.PayloadFormat, allCookies, u)
		sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, origVal)

		// [LAYER 2.1: SMART PAYLOAD GENERATION]
		activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, opts.MaxPayloads, rule.Encoders)

		for _, pLoad := range activePayloads {
			if ctx.Err() != nil {
				goto WaitAndReturn
			}

			// OPTIMIZATION: Nếu đã tìm thấy lỗ hổng tuyệt đối (1.0) cho tham số này, skip toàn bộ payload còn lại
			mu.Lock()
			if bv, exists := bestVulns[paramName]; exists && bv.confidence >= 1.0 {
				mu.Unlock()
				continue
			}
			mu.Unlock()

			fuzzVariants := GenerateFuzzValues(origVal, pLoad, opts.Strategy)
			for _, fVal := range fuzzVariants {
				if ctx.Err() != nil {
					goto WaitAndReturn
				}
				wg.Add(1)
				go func(pName, finalValue, payload string, pCtx SQLiContext) {
					defer wg.Done()
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					defer func() { <-sem }()

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					currentFuzz := url.Values{}
					for k, v := range fuzzTargets {
						if k == pName {
							currentFuzz.Set(k, finalValue)
						} else {
							currentFuzz.Set(k, v[0])
						}
					}
					setupSQLiRequest(req, ep.Method, currentFuzz, ep.PayloadFormat, allCookies, u)

					start := time.Now()
					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					duration := time.Since(start)

					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					isVuln := false
					evidence := ""
					confidence := 0.0

					// 1. Probe-based or Error-based (High Confidence)
					if pCtx.VulnerableByProbe && (strings.Contains(payload, "'") || strings.Contains(payload, "\"")) {
						isVuln = true
						confidence = 1.0
						evidence = fmt.Sprintf("[Confidence: 1.00] SQL Probe matched Error: %s", pCtx.ProbeEvidence)
					} else {
						lowerBody := strings.ToLower(bodyStr)
						for _, sig := range rule.Signatures {
							if strings.Contains(lowerBody, strings.ToLower(sig)) {
								isVuln = true
								confidence = 1.0
								evidence = fmt.Sprintf("[Confidence: 1.00] SQL Error: %s", sig)
								break
							}
						}
					}

					// 2. Time-based Blind (Medium-High Confidence)
					if !isVuln && duration >= (baselineDuration + 5*time.Second) {
						isVuln = true
						confidence = 0.90
						evidence = fmt.Sprintf("[Confidence: 0.90] Time-based SQLi (took %v, baseline %v)", duration, baselineDuration)
					}

					// 3. Differential Analysis (Medium Confidence)
					if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
						diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
						// DYNAMIC THRESHOLD: Nếu body cực nhỏ, ta vẫn dùng tỉ lệ threshold nhưng tối thiểu 5 bytes hoặc 10%
						minDelta := 10.0
						if opts.DifferentialThreshold < 0.05 { minDelta = 5.0 }
						
						if diff > float64(baselineBodyLen)*opts.DifferentialThreshold || (baselineBodyLen < 200 && diff > minDelta) {
							isVuln = true
							confidence = 0.80
							evidence = fmt.Sprintf("[Confidence: 0.80] Differential Anomaly Detected")
						}
					}

					if isVuln {
						mu.Lock()
						existing, exists := bestVulns[pName]
						if !exists || confidence > existing.confidence {
							bestVulns[pName] = &bestVuln{
								confidence: confidence,
								vuln: domain.Vulnerability{
									ID:        uuid.New(),
									ScanID:    scanID,
									Type:      "SQL Injection",
									Severity:  rule.Severity,
									Confidence: confidence,
									Context:    sqliCtx.Database,
									URL:       ep.URL,
									Parameter: pName,
									Payload:   payload,
									Evidence:  evidence,
									CreatedAt: time.Now(),
								},
							}
							l.Info("⚠️ SQLi UPDATED/FOUND with best confidence", zap.String("param", pName), zap.Float64("conf", confidence))
						}
						mu.Unlock()
					}
				}(paramName, fVal, pLoad, sqliCtx)
			}
		}
	}

	// --- [PHASE 3: COOKIE FUZZING] ---
	for cookieName, cookieValue := range allCookies {
		if ctx.Err() != nil {
			goto WaitAndReturn
		}

		probeReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
		fuzzCookies := make(map[string]string)
		for k, v := range allCookies {
			if k == cookieName {
				fuzzCookies[k] = "'\""
			} else {
				fuzzCookies[k] = v
			}
		}
		setupSQLiRequest(probeReq, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u)
		sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, cookieValue)

		activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, opts.MaxPayloads, rule.Encoders)

		for _, pLoad := range activePayloads {
			if ctx.Err() != nil {
				goto WaitAndReturn
			}

			mu.Lock()
			if bv, exists := bestVulns[cookieName+"_cookie"]; exists && bv.confidence >= 1.0 {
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
				go func(cName, finalValue, payload string, pCtx SQLiContext) {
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
					setupSQLiRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u)

					startTime := time.Now()
					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}
					duration := time.Since(startTime)

					bodyBytes, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					isVuln := false
					evidence := ""
					confidence := 0.0

					if pCtx.VulnerableByProbe && (strings.Contains(payload, "'") || strings.Contains(payload, "\"")) {
						isVuln = true
						confidence = 1.0
						evidence = fmt.Sprintf("[Confidence: 1.00] SQL Probe Error in Cookie: %s", pCtx.ProbeEvidence)
					} else {
						lowerBody := strings.ToLower(bodyStr)
						for _, sig := range rule.Signatures {
							if strings.Contains(lowerBody, strings.ToLower(sig)) {
								isVuln = true
								confidence = 1.0
								evidence = fmt.Sprintf("[Confidence: 1.00] SQL Error in Cookie: %s", sig)
								break
							}
						}
					}

					// Time-based check for Cookie
					if !isVuln && duration >= (baselineDuration + 5*time.Second) {
						isVuln = true
						confidence = 0.90
						evidence = fmt.Sprintf("[Confidence: 0.90] Time-based SQLi via Cookie (took %v, baseline %v)", duration, baselineDuration)
					}

					// Differential Analysis for Cookie
					if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
						diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
						minDelta := 10.0
						if opts.DifferentialThreshold < 0.05 { minDelta = 5.0 }
						
						if diff > float64(baselineBodyLen)*opts.DifferentialThreshold || (baselineBodyLen < 200 && diff > minDelta) {
							isVuln = true
							confidence = 0.80
							evidence = fmt.Sprintf("[Confidence: 0.80] Differential Anomaly Detected via Cookie")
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
									Severity: rule.Severity, Confidence: confidence, Context: sqliCtx.Database,
									URL: ep.URL, Parameter: cName + " (Cookie)",
									Payload: payload, Evidence: evidence, CreatedAt: time.Now(),
								},
							}
						}
						mu.Unlock()
					}
				}(cookieName, fVal, pLoad, sqliCtx)
			}
		}
	}

	// --- [PHASE 4: HEADER FUZZING] ---
	for _, hName := range headerTargets {
		if ctx.Err() != nil {
			goto WaitAndReturn
		}
		
		probeReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
		setupSQLiRequest(probeReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)
		probeReq.Header.Set(hName, "'\"")
		sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, "SafeText")

		activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, opts.MaxPayloads, rule.Encoders)

		for _, pLoad := range activePayloads {
			if ctx.Err() != nil {
				goto WaitAndReturn
			}

			mu.Lock()
			if bv, exists := bestVulns[hName+"_header"]; exists && bv.confidence >= 1.0 {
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
				go func(hName, finalValue, payload string, pCtx SQLiContext) {
					defer wg.Done()
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					defer func() { <-sem }()

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					setupSQLiRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)
					req.Header.Set(hName, finalValue)

					startTime := time.Now()
					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}
					duration := time.Since(startTime)

					bodyBytes, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					bodyStr := string(bodyBytes)

					isVuln := false
					evidence := ""
					confidence := 0.0

					if pCtx.VulnerableByProbe && (strings.Contains(payload, "'") || strings.Contains(payload, "\"")) {
						isVuln = true
						confidence = 1.0
						evidence = fmt.Sprintf("[Confidence: 1.00] SQL Probe Error in Header: %s", pCtx.ProbeEvidence)
					} else {
						lowerBody := strings.ToLower(bodyStr)
						for _, sig := range rule.Signatures {
							if strings.Contains(lowerBody, strings.ToLower(sig)) {
								isVuln = true
								confidence = 1.0
								evidence = fmt.Sprintf("[Confidence: 1.00] SQL Error in Header: %s", sig)
								break
							}
						}
					}

					// Time-based check for Header
					if !isVuln && duration >= (baselineDuration + 5*time.Second) {
						isVuln = true
						confidence = 0.90
						evidence = fmt.Sprintf("[Confidence: 0.90] Time-based SQLi via Header (took %v, baseline %v)", duration, baselineDuration)
					}

					// Differential Analysis for Header
					if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
						diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
						minDelta := 10.0
						if opts.DifferentialThreshold < 0.05 { minDelta = 5.0 }
						
						if diff > float64(baselineBodyLen)*opts.DifferentialThreshold || (baselineBodyLen < 200 && diff > minDelta) {
							isVuln = true
							confidence = 0.80
							evidence = fmt.Sprintf("[Confidence: 0.80] Differential Anomaly Detected via Header")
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
									Severity: rule.Severity, Confidence: confidence, Context: sqliCtx.Database,
									URL: ep.URL, Parameter: "Header:" + hName,
									Payload: payload, Evidence: evidence, CreatedAt: time.Now(),
								},
							}
						}
						mu.Unlock()
					}
				}(hName, fVal, pLoad, sqliCtx)
			}
		}
	}
 WaitAndReturn:
	wg.Wait()
	// CHUYỂN ĐỔI TỪ MAP SANG SLICE ĐỂ TRẢ VỀ
	for _, bv := range bestVulns {
		vulns = append(vulns, bv.vuln)
	}
	return vulns
}

func setupSQLiRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL) {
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
			parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeSQLi(v[0]))
		}
		req.URL.RawQuery = strings.Join(parts, "&")
	} else {
		if format == domain.FormatJSON {
			m := make(map[string]string)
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
				parts = append(parts, url.QueryEscape(k)+"="+customPayloadEncodeSQLi(v[0]))
			}
			bodyStr := strings.Join(parts, "&")
			req.Body = io.NopCloser(strings.NewReader(bodyStr))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(bodyStr)), nil }
			req.ContentLength = int64(len(bodyStr))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
}
