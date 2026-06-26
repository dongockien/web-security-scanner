package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
	"go.uber.org/zap"
	nethtml "golang.org/x/net/html"
	"golang.org/x/net/html/charset"
	"golang.org/x/text/transform"
)

// toUTF8 chuyển đổi nội dung response về UTF-8 an toàn dựa trên Content-Type header
func toUTF8(content []byte, contentType string) string {
	e, name, _ := charset.DetermineEncoding(content, contentType)
	// [BẢN VÁ]: Bổ sung check e == nil để chống Panic nếu charset không xác định
	if name == "utf-8" || e == nil {
		return string(content)
	}
	reader := transform.NewReader(bytes.NewReader(content), e.NewDecoder())
	result, err := io.ReadAll(reader)
	if err != nil {
		return string(content) // Nếu lỗi transform, trả về chuỗi gốc
	}
	return string(result)
}

type XSSContext struct {
	Type      string // "text", "attribute", "script", "event", "comment", "unknown"
	IsEscaped bool
	Reflected bool
	InSafeTag bool // textarea, title, style, noscript...
	IsEntity  bool // &lt;script&gt;
}

func extractMarker(payload string) string {
	if strings.HasPrefix(payload, "X") && len(payload) >= 5 && !strings.Contains(payload[:5], "<") && !strings.Contains(payload[:5], ">") && !strings.Contains(payload[:5], `"`) && !strings.Contains(payload[:5], `'`) {
		return payload[:5]
	}
	if strings.HasPrefix(payload, "AGPROBE_COOKIE_") && len(payload) >= 23 {
		return payload[:23]
	}
	if strings.HasPrefix(payload, "AG_E_") && len(payload) >= 11 {
		return payload[:11]
	}
	return payload
}

func isXSSReflected(body, rawPayload, wirePayload string) XSSContext {
	marker := extractMarker(rawPayload)
	wireMarker := extractMarker(wirePayload)

	// [LAYER 1: PHÂN TÍCH CẤU TRÚC TRÊN BODY GỐC DỰA TRÊN MARKER]
	// Theo Reviewer 2: Phải phân tích trên body chưa unescape để tokenizer không bị nhầm lẫn
	resRaw := analyzeReflection(body, marker)
	if resRaw.Reflected {
		// [BẢN VÁ BENCHMARK]: Nếu marker xuất hiện nhưng full rawPayload không xuất hiện nguyên vẹn,
		// ta kiểm tra xem các ký tự đặc biệt có bị escape không.
		if rawPayload != marker && !strings.Contains(strings.ToLower(body), strings.ToLower(rawPayload)) {
			escapedPayload := html.EscapeString(rawPayload)
			if strings.Contains(strings.ToLower(body), strings.ToLower(escapedPayload)) {
				resRaw.IsEscaped = true
			}
		}
		if !resRaw.IsEscaped {
			return resRaw
		}
	}

	// State 1B: Tìm chuỗi Network (URL-encoded)
	if !strings.EqualFold(wireMarker, marker) {
		resWire := analyzeReflection(body, wireMarker)
		if resWire.Reflected {
			if wirePayload != wireMarker && !strings.Contains(strings.ToLower(body), strings.ToLower(wirePayload)) {
				escapedWire := html.EscapeString(wirePayload)
				if strings.Contains(strings.ToLower(body), strings.ToLower(escapedWire)) {
					resWire.IsEscaped = true
				}
			}
			if !resWire.IsEscaped {
				if resWire.Type == "attribute" || resWire.Type == "event" || resWire.Type == "script" {
					return resWire
				}
			}
		}
	}

	// [LAYER 2: KIỂM TRA GIẢI MÃ THỰC THỂ (UNESCAPE)]
	// Chỉ làm lớp kiểm tra phụ trợ để tránh bỏ sót các trường hợp &#x3C;
	unescapedBody := html.UnescapeString(body)
	if strings.Contains(strings.ToLower(unescapedBody), strings.ToLower(rawPayload)) {
		// Nếu body gốc KHÔNG chứa payload thô nhưng body unescape LẠI chứa
		// Chứng tỏ server đã escape -> Coi như an toàn (Entity)
		if !strings.Contains(strings.ToLower(body), strings.ToLower(rawPayload)) {
			resRaw.Reflected = true
			resRaw.IsEntity = true
			return resRaw
		}
	}

	return resRaw
}

// analyzeReflection sử dụng HTML Tokenizer để xác định chính xác ngữ cảnh mà chuỗi Probe xuất hiện.
func analyzeReflection(body, probe string) XSSContext {
	res := XSSContext{Type: "unknown", Reflected: false, IsEscaped: false, InSafeTag: false}

	lowerBody := strings.ToLower(body)
	lowerProbe := strings.ToLower(probe)

	if strings.Contains(lowerBody, lowerProbe) {
		res.Reflected = true
	} else {
		escapedProbe := strings.ToLower(html.EscapeString(probe))
		if strings.Contains(lowerBody, escapedProbe) {
			res.Reflected = true
			res.IsEscaped = true
			return res
		}
	}

	if !res.Reflected {
		return res
	}

	trimmedBody := strings.TrimSpace(body)
	if strings.HasPrefix(trimmedBody, "{") || strings.HasPrefix(trimmedBody, "[") {
		res.Type = "json"
		return res
	}

	tokenizer := nethtml.NewTokenizer(strings.NewReader(body))
	stack := []string{}

	for {
		tokenType := tokenizer.Next()
		if tokenType == nethtml.ErrorToken {
			break
		}

		token := tokenizer.Token()

		switch tokenType {
		case nethtml.StartTagToken:
			stack = append(stack, token.Data)
			for _, attr := range token.Attr {
				// [VÁ ĐIỂM MÙ]: Kiểm tra cả Key và Value của thuộc tính
				if strings.Contains(strings.ToLower(attr.Val), lowerProbe) ||
					strings.Contains(strings.ToLower(attr.Key), lowerProbe) {
					res.Reflected = true
					if strings.HasPrefix(strings.ToLower(attr.Key), "on") {
						res.Type = "event"
						return res
					}
					key := strings.ToLower(attr.Key)
					if (key == "src" || key == "href") && strings.HasPrefix(strings.ToLower(attr.Val), "javascript:") {
						res.Type = "javascript_protocol"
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
			if strings.Contains(strings.ToLower(token.Data), lowerProbe) {
				res.Reflected = true
				parent := ""
				if len(stack) > 0 {
					parent = strings.ToLower(stack[len(stack)-1])
				}

				if parent == "script" {
					res.Type = "script"
					return res
				}

				// [MỞ RỘNG]: Danh sách safe tags đầy đủ theo chuẩn hiện đại
				safeTags := map[string]bool{
					"textarea": true, "title": true, "style": true,
					"noscript": true, "xmp": true, "plaintext": true,
					"listing": true, "template": true,
				}
				if safeTags[parent] {
					res.InSafeTag = true
				}

				res.Type = "text"
				return res
			}
		case nethtml.CommentToken:
			if strings.Contains(strings.ToLower(token.Data), lowerProbe) {
				res.Reflected = true
				res.Type = "comment"
				return res
			}
		}
	}

	if res.Reflected && res.Type == "unknown" {
		if strings.Contains(lowerProbe, "<") || strings.Contains(lowerProbe, ">") {
			res.Type = "broken_context"
		}
	}

	return res
}

// generateSmartPayloads tạo danh sách payload tối ưu nhất cho ngữ cảnh hiện tại (Layer 2)
func generateSmartPayloads(xssCtx XSSContext, originalPayloads []string, maxCount int, antiContexts []string) []string {
	for _, ac := range antiContexts {
		if strings.EqualFold(xssCtx.Type, ac) {
			return nil
		}
	}

	var smart []string

	// [LAYER: ENTERPRISE BYPASS PAYLOADS]
	switch xssCtx.Type {
	case "attribute":
		smart = append(smart, "\"><script>alert(1)</script>", "'><script>alert(1)</script>", "\" onmouseover=\"alert(1)", "' onmouseover='alert(1)", "\"><svg/onload=alert(1)>", "\" autofocus onfocus=alert(1) x=\"")
	case "event":
		smart = append(smart, "alert(1)", "confirm(1)", "prompt(1)", "javascript:alert(1)")
	case "script":
		smart = append(smart, "';alert(1)//", "\");alert(1)//", "`-alert(1)-`", "*/alert(1)/*", "</script><svg/onload=alert(1)>")
	case "text":
		smart = append(smart, "<script>alert(1)</script>", "<svg/onload=alert(1)>", "<img src=x onerror=alert(1)>", "<sCrIpT>alert(1)</sCrIpT>", "<iframe src=\"javascript:alert(1)\">", "<details open ontoggle=alert(1)>")
	case "javascript_protocol":
		smart = append(smart, "javascript:alert(1)", "javascript:confirm(1)//")
	case "broken_context":
		smart = append(smart, "<svg/onload=alert(1)>", "\"><script>alert(1)</script>", "';alert(1)//")
	case "json":
		smart = append(smart, "\"},\"x\":alert(1),\"y\":\"", "\"><script>alert(1)</script>")
	}

	smart = append(smart, originalPayloads...)

	if len(smart) > maxCount && maxCount > 0 {
		return smart[:maxCount]
	}
	return smart
}

// calculateConfidence tính toán độ tin cậy của phát hiện (Layer 2)
func calculateConfidence(xssCtx XSSContext) float64 {
	// [BẢN VÁ]: Trọng số XSS không phụ thuộc vào Probe ban đầu bị escaped hay không.
	// Nếu Payload thực tế lọt qua được và chạy, nó LÀ LỖ HỔNG!
	switch xssCtx.Type {
	case "event", "script", "javascript_protocol", "broken_context":
		return 1.0
	case "attribute":
		return 0.9
	case "text":
		if xssCtx.InSafeTag {
			return 0.2
		}
		return 0.85
	case "json":
		return 0.4
	}
	return 0.5
}

var xssBlacklistRegex = regexp.MustCompile(`(?i)\b(password|pass|pwd|token|csrf|email|logout)\b`)

// CheckXSS thực hiện kiểm thử lỗ hổng XSS (Layer 2)

func CheckXSS(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule, opts ScanOptions, limiter Limiter, l *zap.Logger) []domain.Vulnerability {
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
		l.Warn("Không tìm thấy tham số gốc, kích hoạt Active Param Mining (XSS Wordlist)", zap.String("url", ep.URL))

		// Danh sách các tham số thường in thẳng ra màn hình (Reflected)
		commonXSSParams := []string{"q", "search", "name", "msg", "keyword", "url", "redirect", "next", "ref", "query"}
		for _, param := range commonXSSParams {
			fuzzTargets.Set(param, "test_value")
		}
		fuzzTargets.Set("Submit", "Submit")
		fuzzTargets.Set("btnSign", "Sign+Guestbook")
	}
	baseReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
	setupXSSRequest(baseReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u)

	client := httpclient.GlobalClient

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
		const batchSize = 15
		for i := 0; i < len(targets); i += batchSize {
			if ctx.Err() != nil {
				return
			}

			end := i + batchSize
			if end > len(targets) {
				end = len(targets)
			}
			batchTargets := targets[i:end]

			probeReq := baseReq.Clone(ctx)
			markers := make(map[string]InjectionTarget)

			for _, target := range batchTargets {
				marker := "AG_E_" + uuid.New().String()[:6]
				markers[marker] = target
				_ = target.Apply(probeReq, marker)
			}

			if limiter != nil {
				_ = limiter.Wait(ctx)
			}

			respP, errP := doRequestWithRetry(ctx, client, probeReq, nil, RetryPolicy{Mode: RetryBestEffort, MaxAttempts: 3})
			if errP != nil || respP == nil {
				continue
			}

			bodyBytes, _ := httpclient.ReadSafeResponseBody(respP)
			respP.Body.Close()
			bodyStr := toUTF8(bodyBytes, respP.Header.Get("Content-Type"))

			for marker, target := range markers {
				if ctx.Err() != nil {
					return
				}

				if !strings.Contains(bodyStr, marker) {
					continue
				}

				xssCtx := analyzeReflection(bodyStr, marker)
				if !xssCtx.Reflected {
					continue
				}

				activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, opts.MaxPayloads, nil)

				for _, payload := range activePayloads {
					fuzzVariants := GenerateFuzzValues(target.OriginalValue(), payload, opts.Strategy)
					for _, fVal := range fuzzVariants {
						if ctx.Err() != nil {
							return
						}

						// 1. Dựng lại khung Request với đầy đủ tham số gốc (Bao gồm cả Submit=Submit)
						pValues := url.Values{}
						for k, v := range fuzzTargets {
							pValues.Set(k, v[0])
						}

						req, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
						setupXSSRequest(req, ep.Method, pValues, ep.PayloadFormat, allCookies, u)

						// 3. Encode Payload NGAY TRƯỚC KHI Inject
						encodedFuzzValue := ApplyEncoders(fVal, rule.Encoders)

						// 4. Inject Payload bằng tính đa hình
						_ = target.Apply(req, encodedFuzzValue)

						jobs <- FuzzJob{
							Target:      target,
							Payload:     payload,
							Rule:        rule,
							BaseContext: xssCtx,
							Request:     req,
							Evaluate: func(resp *http.Response, body []byte, duration time.Duration) *DetectionResult {
								return evaluateXSS(resp, body, fVal, encodedFuzzValue)
							},
						}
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
		if ctxRaw, ok := res.ContextRaw.(XSSContext); ok {
			// Hiển thị chuẩn mực: Reflected XSS (Ngữ cảnh: thuộc tính/văn bản/javascript...)
			contextStr = fmt.Sprintf("Reflected XSS (Context: %s)", ctxRaw.Type)
		}

		var variant domain.VulnVariant
		if res.Detection.Reason == ReasonXSSReflected {
			variant = domain.VariantXSSReflected
		} else {
			variant = domain.VariantNone
		}

		finalVulns = append(finalVulns, domain.Vulnerability{
			ID:         uuid.New(),
			ScanID:     scanID,
			Category:   domain.CategoryXSS,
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

func evaluateXSS(resp *http.Response, body []byte, rawPayload string, wirePayload string) *DetectionResult {
	if resp == nil {
		return nil
	}

	contentType := resp.Header.Get("Content-Type")
	bodyStr := toUTF8(body, contentType)

	ctLower := strings.ToLower(contentType)
	if strings.Contains(ctLower, "image/") || strings.Contains(ctLower, "pdf") || strings.Contains(ctLower, "octet-stream") || strings.Contains(ctLower, "video/") || strings.Contains(ctLower, "audio/") {
		return nil
	}

	evalCtx := isXSSReflected(bodyStr, rawPayload, wirePayload)

	// lowerBody := strings.ToLower(bodyStr)
	// lowerPayload := strings.ToLower(payload)

	// // Kiểm tra xem payload có bị đổi hay escape không
	// if strings.Contains(lowerBody, lowerPayload) {
	// 	evalCtx.Reflected = true
	// 	evalCtx.IsEscaped = false
	// } else {
	// 	escapedPayload := html.EscapeString(payload)
	// 	if strings.Contains(lowerBody, strings.ToLower(escapedPayload)) {
	// 		evalCtx.Reflected = true
	// 		evalCtx.IsEscaped = true
	// 	} else {
	// 		evalCtx.Reflected = false
	// 	}
	// }

	if !evalCtx.Reflected {
		return nil
	}

	confidence := calculateConfidence(evalCtx)
	if evalCtx.IsEscaped && confidence < 0.3 {
		return nil
	}

	evidence := fmt.Sprintf("Reflected in %s", evalCtx.Type)
	if evalCtx.IsEscaped {
		evidence += " [Partially Escaped]"
	}

	return &DetectionResult{
		IsVuln:     true,
		Reason:     ReasonXSSReflected,
		Confidence: confidence,
		Evidence:   evidence,
	}
}

func setupXSSRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL) {
	method = strings.ToUpper(method)
	if method == "" {
		method = "GET"
	}
	req.Method = method
	req.Header.Set("User-Agent", util.GetRandomUserAgent())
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
