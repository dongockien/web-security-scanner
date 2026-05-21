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
)

type SQLiContext struct {
	Type              string // "numeric", "string", "unknown"
	Database          string // "mysql", "postgresql", "sqlite", "mssql", "oracle", "unknown"
	VulnerableByProbe bool
	ProbeEvidence     string
}

// detectSQLiContext xác định kiểu dữ liệu của tham số và thực hiện Probe để phát hiện lỗi sớm
func detectSQLiContext(ctx context.Context, client *http.Client, req *http.Request, limiter Limiter, signatures []string, val string) SQLiContext {
	res := SQLiContext{Type: "string", Database: "unknown", VulnerableByProbe: false}

	// 1. Xác định Numeric/String dựa trên giá trị gốc
	isNumeric := true
	if val == "" {
		isNumeric = false
	}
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

	// [FEATURE] Payloads thô (RAW) từ Rule - KHÔNG áp dụng Encoder ở đây
	processedPayloads := rawPayloads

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

	// [CHẾ ĐỘ ENTERPRISE]: Đã được Engine tính toán sẵn, Scanner không cần check logic 0 hay 100 nữa
	limit := maxCount

	count := 0
	for _, p := range processedPayloads {
		if count >= limit {
			break
		}

		match := false
		if sqliCtx.Type == "numeric" {
			if !strings.Contains(p, "'") && !strings.Contains(p, "\"") {
				match = true
			}
		} else {
			if strings.Contains(p, "'") || strings.Contains(p, "\"") {
				match = true
			}
		}

		if match {
			smart = append(smart, p)
			count++
		}
	}

	return smart
}

// customPayloadEncodeSQLi mã hóa chuẩn HTTP nhưng vẫn đảm bảo tính tương thích cao (2-in-1)

func CheckSQLInjection(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, opts ScanOptions, limiter Limiter, l *zap.Logger) []domain.Vulnerability {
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
		setupSQLiRequest(baseReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u, "", nil)

		startBase := time.Now()
		respB, errB := doRequestWithRetry(ctx, client, baseReq, limiter)
		baselineDuration = time.Since(startBase)

		if errB == nil && respB != nil {
			baselineStatusCode = respB.StatusCode
			bBytes, _ := io.ReadAll(respB.Body)
			baselineBodyLen = len(bBytes)
			respB.Body.Close()
		} else {
			l.Warn("Lỗi thiết lập mốc cơ sở (SQLi Baseline FAILED)", zap.String("url", baseURL), zap.Error(errB))
		}
	}

	if baselineStatusCode != 200 {
		l.Warn("Bỏ qua kiểm thử điểm cuối do mốc cơ sở không phản hồi 200 (SQLi skipping endpoint due to non-200 baseline)", zap.String("url", baseURL), zap.Int("status", baselineStatusCode))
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
		setupSQLiRequest(probeReq, ep.Method, pValues, ep.PayloadFormat, allCookies, u, paramName, rule.Encoders)
		sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, origVal)

		// [LAYER 2.1: SMART PAYLOAD GENERATION]
		limitPayloads := opts.MaxPayloads
		if !sqliCtx.VulnerableByProbe {
			maxSqliSafe := opts.MaxSqliSafeCapping
			if maxSqliSafe <= 0 {
				maxSqliSafe = 10
			}
			limitPayloads = maxSqliSafe
		}
		activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, limitPayloads, rule.Encoders)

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
					setupSQLiRequest(req, ep.Method, currentFuzz, ep.PayloadFormat, allCookies, u, pName, rule.Encoders)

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
					if !isVuln {
						// --- [XÁC MINH ĐỘNG (DYNAMIC MULTI-PASS)] ---
						expectedDelay := 5 * time.Second
						suspectThreshold := baselineDuration + expectedDelay - 1*time.Second

						if duration >= suspectThreshold {
							l.Debug("Nghi vấn độ trễ thời gian (Pass 1 Suspect), đang xác minh...", zap.String("param", pName))

							// [PASS 2: REQUEST SẠCH]
							vReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
							vFuzz := url.Values{}
							for k, v := range fuzzTargets {
								if k == pName {
									vFuzz.Set(k, paramValues[0]) // Dùng giá trị gốc
								} else {
									vFuzz.Set(k, v[0])
								}
							}
							setupSQLiRequest(vReq, ep.Method, vFuzz, ep.PayloadFormat, allCookies, u, pName, nil)

							vStart := time.Now()
							_, vErr := doRequestWithRetry(ctx, client, vReq, limiter)
							cleanDuration := time.Since(vStart)

							if vErr == nil {
								// Nếu request sạch cũng mất nhiều thời gian -> Server Lag
								if cleanDuration >= suspectThreshold {
									l.Debug("[FP_PREVENTION] SQLi Suspect rejected: Global server lag detected",
										zap.String("url", ep.URL),
										zap.Duration("clean_dur", cleanDuration))
								} else {
									// [PASS 3: XÁC NHẬN CHÉO]
									longPayload := strings.Replace(payload, "5", "10", 1)
									longPayload = strings.Replace(longPayload, "5000000", "10000000", 1)

									longReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
									lFuzz := url.Values{}
									for k, v := range fuzzTargets {
										if k == pName {
											lFuzz.Set(k, longPayload)
										} else {
											lFuzz.Set(k, v[0])
										}
									}
									setupSQLiRequest(longReq, ep.Method, lFuzz, ep.PayloadFormat, allCookies, u, pName, rule.Encoders)

									lStart := time.Now()
									_, lErr := doRequestWithRetry(ctx, client, longReq, limiter)
									longDuration := time.Since(lStart)

									if lErr == nil {
										expectedLongDelay := 10 * time.Second
										confirmThreshold := cleanDuration + expectedLongDelay - 1*time.Second

										if longDuration >= confirmThreshold {
											isVuln = true
											confidence = 1.0
											evidence = fmt.Sprintf("Payload: %s | Evidence: [Verified] Dynamic Multi-pass (Clean: %v, Sleep5: %v, Sleep10: %v)", payload, cleanDuration, duration, longDuration)
										} else {
											l.Debug("[FP_PREVENTION] SQLi Suspect rejected: Time-ratio mismatch (Jitter)",
												zap.String("url", ep.URL),
												zap.Duration("clean_dur", cleanDuration),
												zap.Duration("long_dur", longDuration))
										}
									}
								}
							}
						}
					}

					// 3. Differential Analysis (Medium Confidence)
					if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
						diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
						// DYNAMIC THRESHOLD: Nếu body cực nhỏ, ta vẫn dùng tỉ lệ threshold nhưng tối thiểu 5 bytes hoặc 10%
						minDelta := 10.0
						if opts.DifferentialThreshold < 0.05 {
							minDelta = 5.0
						}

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
									ID:         uuid.New(),
									ScanID:     scanID,
									Type:       rule.Type,
									Severity:   rule.Severity,
									Confidence: confidence,
									Context:    sqliCtx.Database,
									URL:        ep.URL,
									Parameter:  pName,
									Payload:    payload,
									Evidence:   evidence,
									CreatedAt:  time.Now(),
								},
							}
							l.Info(fmt.Sprintf("[VULN_FOUND] SQL Injection | Confidence: %.2f | Param: %s", confidence, pName),
								zap.String("url", ep.URL),
								zap.String("scan_id", scanID.String()))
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
		setupSQLiRequest(probeReq, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u, "", nil)
		sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, cookieValue)

		maxSecondary := opts.MaxSecondaryCapping
		if maxSecondary <= 0 {
			maxSecondary = 5
		}
		activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, maxSecondary, rule.Encoders)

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
					setupSQLiRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u, "", nil)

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
					if !isVuln && duration >= (baselineDuration+5*time.Second) {
						isVuln = true
						confidence = 0.90
						evidence = fmt.Sprintf("[Confidence: 0.90] Time-based SQLi via Cookie (took %v, baseline %v)", duration, baselineDuration)
					}

					// Differential Analysis for Cookie
					if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
						diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
						minDelta := 10.0
						if opts.DifferentialThreshold < 0.05 {
							minDelta = 5.0
						}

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
		setupSQLiRequest(probeReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u, "", nil)
		probeReq.Header.Set(hName, "'\"")
		sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, "SafeText")

		maxSecondary := opts.MaxSecondaryCapping
		if maxSecondary <= 0 {
			maxSecondary = 5
		}
		activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, maxSecondary, rule.Encoders)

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
					setupSQLiRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u, hName, rule.Encoders)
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
					if !isVuln && duration >= (baselineDuration+5*time.Second) {
						isVuln = true
						confidence = 0.90
						evidence = fmt.Sprintf("[Confidence: 0.90] Time-based SQLi via Header (took %v, baseline %v)", duration, baselineDuration)
					}

					// Differential Analysis for Header
					if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
						diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
						minDelta := 10.0
						if opts.DifferentialThreshold < 0.05 {
							minDelta = 5.0
						}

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

func setupSQLiRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL, pName string, encoders []string) {
	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	req.Header.Set("Connection", "close")
	req.Header.Set("Referer", u.String())
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	// [BẢN VÁ]: Ép Go gửi Cookie Raw để không bị mất Session khi Payload có ký tự đặc biệt (như dấu ngoặc kép)
	// Tránh lỗi "net/http: invalid byte '\"' in Cookie.Value; dropping invalid bytes"
	var cookieParts []string
	for k, v := range cookies {
		cookieParts = append(cookieParts, fmt.Sprintf("%s=%s", k, v))
	}
	if len(cookieParts) > 0 {
		req.Header.Set("Cookie", strings.Join(cookieParts, "; "))
	}

	// [BẢN VÁ BENCHMARK]: Chuẩn hóa việc Fuzz bằng cách sử dụng chính url.Values để mã hóa,
	// tránh việc nối chuỗi QueryEscape chay làm biến dạng payload.
	finalParams := url.Values{}
	for k, v := range params {
		if len(v) == 0 {
			continue
		}
		if k == pName {
			fuzzedValue := ApplyEncoders(v[0], encoders)
			finalParams.Set(k, fuzzedValue)
		} else {
			finalParams.Set(k, v[0])
		}
	}

	if strings.ToUpper(method) == "GET" {
		req.URL.RawQuery = finalParams.Encode()
	} else {
		if format == domain.FormatJSON {
			m := make(map[string]interface{})
			for k, v := range finalParams {
				m[k] = v[0]
			}
			buffer := new(bytes.Buffer)
			encoder := json.NewEncoder(buffer)
			encoder.SetEscapeHTML(false)
			_ = encoder.Encode(m)

			req.Body = io.NopCloser(bytes.NewReader(buffer.Bytes()))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buffer.Bytes())), nil }
			req.ContentLength = int64(buffer.Len())
			req.Header.Set("Content-Type", "application/json")
		} else {
			bodyStr := finalParams.Encode()
			req.Body = io.NopCloser(strings.NewReader(bodyStr))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(bodyStr)), nil }
			req.ContentLength = int64(len(bodyStr))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
}
