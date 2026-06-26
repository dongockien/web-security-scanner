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
	resp, err := doRequestWithRetry(ctx, client, req, limiter, RetryPolicy{Mode: RetryBestEffort, MaxAttempts: 3})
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
func generateSmartSQLiPayloads(sqliCtx SQLiContext, rawPayloads []string, maxCount int) []string {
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
	if l == nil {
		l = logger.Log
	}

	u, err := url.Parse(ep.URL)
	if err != nil {
		return nil
	}

	allCookies := make(map[string]string)
	for k, v := range cookies {
		allCookies[k] = v
	}
	for k, v := range ep.Cookies {
		allCookies[k] = v
	}

	baseURL := u.Scheme + "://" + u.Host + u.Path
	// fuzzTargets := url.Values{}
	// if ep.Method == "GET" {
	// 	fuzzTargets = u.Query()
	// } else {
	// 	for k, v := range ep.ParamData {
	// 		fuzzTargets.Add(k, v)
	// 	}
	// }
	fuzzTargets := url.Values{}

	// 1. Lấy tham số từ Query URL
	for k, v := range u.Query() {
		fuzzTargets[k] = v
	}

	// 2. Lấy TẤT CẢ tham số từ Form HTML (Bất kể GET hay POST)
	if ep.ParamData != nil {
		for k, v := range ep.ParamData {
			if _, exists := fuzzTargets[k]; !exists {
				fuzzTargets.Set(k, v)
			}
		}
	}
	if len(fuzzTargets) == 0 {
		l.Warn("Không tìm thấy tham số gốc, kích hoạt Active Param Mining (SQLi Wordlist)", zap.String("url", ep.URL))

		// Danh sách tham số Generic thường tương tác với Database
		commonSQLiParams := []string{"id", "cat", "category", "page", "user", "role", "dir", "sort", "filter"}
		for _, param := range commonSQLiParams {
			fuzzTargets.Set(param, "1") // Dùng giá trị số để dễ kích hoạt lỗi DB
		}
		fuzzTargets.Set("Submit", "Submit")
	}

	baseReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
	setupSQLiRequest(baseReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)

	client := httpclient.GlobalClient
	startBase := time.Now()
	respB, errB := doRequestWithRetry(ctx, client, baseReq, limiter, RetryPolicy{Mode: RetryBestEffort, MaxAttempts: 3})
	baselineDuration := time.Since(startBase)

	var baselineBodyLen int
	var baselineStatusCode int
	if errB == nil && respB != nil {
		baselineStatusCode = respB.StatusCode
		bBytes, _ := httpclient.ReadSafeResponseBody(respB)
		baselineBodyLen = len(bBytes)
		respB.Body.Close()
	}

	if baselineStatusCode >= 500 {
		l.Warn("Baseline returned 5xx, endpoint might be down. Continuing anyway.", zap.String("url", baseURL), zap.Int("status", baselineStatusCode))
	} else if baselineStatusCode != 200 {
		l.Debug("Baseline returned non-200 status. Proceeding to fuzz anyway.", zap.String("url", baseURL), zap.Int("status", baselineStatusCode))
	}

	// =====================================================================
	// BẢN VÁ 1: LỌC COOKIE TRÁNH CHẾT SESSION
	// =====================================================================
	var targets []InjectionTarget
	for pName, pVals := range fuzzTargets {
		if xssBlacklistRegex.MatchString(pName) {
			continue
		}
		if len(pVals) > 0 {
			targets = append(targets, &ParamTarget{PName: pName, POriginalValue: pVals[0]})
		}
	}

	ignoredCookies := map[string]bool{"phpsessid": true, "security": true, "xsrf-token": true, "csrf-token": true, "session": true, "jsessionid": true}
	for cName, cVal := range allCookies {
		if !ignoredCookies[strings.ToLower(cName)] {
			targets = append(targets, &CookieTarget{CName: cName, COriginalValue: cVal})
		}
	}

	headerTargets := []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Client-IP", "X-Real-IP"}
	for _, hName := range headerTargets {
		targets = append(targets, &HeaderTarget{HName: hName, HOriginalValue: "127.0.0.1"})
	}

	if opts.MaxConcurrency <= 0 {
		opts.MaxConcurrency = 5
	}
	executor := JobExecutor{MaxConcurrency: opts.MaxConcurrency, Limiter: limiter, Client: client}
	jobs := make(chan FuzzJob, opts.MaxConcurrency*2)

	go func() {
		defer close(jobs)
		for _, target := range targets {
			if ctx.Err() != nil {
				return
			}

			probeReq := baseReq.Clone(ctx)
			_ = target.Apply(probeReq, "'\"")

			sqliCtx := detectSQLiContext(ctx, client, probeReq, limiter, rule.Signatures, target.OriginalValue())

			limitPayloads := opts.MaxPayloads
			if !sqliCtx.VulnerableByProbe {
				limitPayloads = opts.MaxQLiSafeCapping
				if limitPayloads <= 0 {
					limitPayloads = 10
				}
			}
			activePayloads := generateSmartSQLiPayloads(sqliCtx, rule.Payloads, limitPayloads)

			for _, payload := range activePayloads {
				fuzzVariants := GenerateFuzzValues(target.OriginalValue(), payload, opts.Strategy)
				for _, fVal := range fuzzVariants {
					if ctx.Err() != nil {
						return
					}

					// =====================================================================
					// BẢN VÁ 2: DỰNG LẠI REQUEST VÀ CHỐNG DOUBLE ENCODING
					// =====================================================================
					pValues := url.Values{}
					for k, v := range fuzzTargets {
						pValues.Set(k, v[0])
					}

					req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
					setupSQLiRequest(req, ep.Method, pValues, ep.PayloadFormat, allCookies, u)

					// 3. Encode Payload NGAY TRƯỚC KHI Inject
					encodedFuzzValue := ApplyEncoders(fVal, rule.Encoders)

					// 4. Inject Payload bằng tính đa hình
					_ = target.Apply(req, encodedFuzzValue)

					jobs <- FuzzJob{
						Target:      target,
						Payload:     payload,
						Rule:        rule,
						BaseContext: sqliCtx,
						Request:     req,
						Evaluate: func(resp *http.Response, body []byte, duration time.Duration) *DetectionResult {
							return evaluateSQLi(resp, body, duration, baselineBodyLen, baselineDuration, opts, rule.Signatures)
						},
					}
				}
			}
		}
	}()

	results := executor.ExecuteFuzzJobs(ctx, jobs)

	type bestVuln struct {
		Confidence float64
		Result     FuzzResult
	}
	bestMap := make(map[string]*bestVuln)

	for res := range results {
		key := fmt.Sprintf("%s_%s", res.Target.Type(), res.Target.Name())
		if existing, ok := bestMap[key]; !ok || res.Detection.Confidence > existing.Confidence {
			bestMap[key] = &bestVuln{Confidence: res.Detection.Confidence, Result: res}
		}
	}

	var finalVulns []domain.Vulnerability
	for _, bv := range bestMap {
		res := bv.Result

		var contextStr string
		if ctxRaw, ok := res.ContextRaw.(SQLiContext); ok {
			dbName := ctxRaw.Database
			if dbName == "unknown" {
				dbName = "DB Unknown"
			}

			// [BẢN VÁ LINTER QF1003]: Dùng Switch thay cho If/Else
			switch res.Detection.Reason {
			case ReasonSQLTime:
				contextStr = fmt.Sprintf("Time-based Blind SQLi (%s)", dbName)
			case ReasonSQLDifferential:
				contextStr = fmt.Sprintf("Boolean-based Blind SQLi (%s)", dbName)
			default:
				contextStr = fmt.Sprintf("Error-based SQLi (%s)", dbName)
			}
		}

		var variant domain.VulnVariant
		switch res.Detection.Reason {
		case ReasonSQLError:
			variant = domain.VariantSQLiError
		case ReasonSQLTime:
			variant = domain.VariantSQLiTime
		case ReasonSQLDifferential:
			variant = domain.VariantSQLiBoolean
		default:
			variant = domain.VariantNone
		}
		finalVulns = append(finalVulns, domain.Vulnerability{
			ID:         uuid.New(),
			ScanID:     scanID,
			Category:   domain.CategorySQLi,
			Variant:    variant,
			CWE:        rule.CWE,
			Severity:   rule.Severity,
			Confidence: res.Detection.Confidence,
			Context:    contextStr,
			URL:        ep.URL,
			Parameter:  res.Target.Name() + " (" + string(res.Target.Type()) + ")",
			Payload:    res.Payload,
			Evidence:   res.Detection.Evidence,
			CreatedAt:  time.Now(),
		})
	}
	return finalVulns
}

func evaluateSQLi(resp *http.Response, body []byte, duration time.Duration, baselineBodyLen int, baselineDuration time.Duration, opts ScanOptions, signatures []string) *DetectionResult {
	if resp == nil {
		return nil
	}

	isVuln := false
	confidence := 0.0
	evidence := ""
	reason := ReasonSQLError
	bodyStr := strings.ToLower(string(body))

	// Error-based SQLi (Dựa trên Signature)
	for _, sig := range signatures {
		if strings.Contains(bodyStr, strings.ToLower(sig)) {
			isVuln = true
			confidence = 0.95
			evidence = fmt.Sprintf("[Confidence: 0.95] SQL Error Detected: %s", sig)
			reason = ReasonSQLError
			break
		}
	}
	if !isVuln {
		threshold := baselineDuration * 3
		if threshold < 3*time.Second {
			threshold = 3 * time.Second
		}
		if duration > threshold && duration >= 5*time.Second {
			isVuln = true
			confidence = 0.85
			evidence = fmt.Sprintf("[Confidence: 0.85] Time Delay Detected: %v (Baseline: %v)", duration, baselineDuration)
			reason = ReasonSQLTime
		}
	}

	if !isVuln && resp.StatusCode == 200 && baselineBodyLen > 0 {
		diff := math.Abs(float64(len(bodyStr) - baselineBodyLen))
		// Phát hiện thay đổi >= 35 bytes (để bỏ qua các token ngẫu nhiên nhưng bắt được dữ liệu trích xuất)
		if diff >= 35.0 || diff > float64(baselineBodyLen)*opts.DifferentialThreshold {
			isVuln = true
			confidence = 0.80
			evidence = "[Confidence: 0.80] Differential Anomaly Detected"
			reason = ReasonSQLDifferential
		}
	}

	if !isVuln {
		return nil
	}

	return &DetectionResult{
		IsVuln:     true,
		Reason:     reason,
		Confidence: confidence,
		Evidence:   evidence,
	}
}

func setupSQLiRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL) {
	// Ép Method chuẩn, chống lỗi 404 khi Crawler rớt dữ liệu
	method = strings.ToUpper(method)
	if method == "" {
		method = "GET"
	}
	req.Method = method
	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	req.Header.Set("Connection", "close")
	req.Header.Set("Referer", u.String())
	req.Header.Set("Origin", u.Scheme+"://"+u.Host)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	if strings.ToUpper(method) == "GET" {
		req.URL.RawQuery = params.Encode()
	} else {
		if format == domain.FormatJSON {
			m := make(map[string]interface{})
			for k, v := range params {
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
			bodyStr := params.Encode()
			req.Body = io.NopCloser(strings.NewReader(bodyStr))
			req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(bodyStr)), nil }
			req.ContentLength = int64(len(bodyStr))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
}
