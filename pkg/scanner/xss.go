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
	"sync"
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
	if strings.ToLower(wireMarker) != strings.ToLower(marker) {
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
func generateSmartPayloads(xssCtx XSSContext, originalPayloads []string, maxCount int, encoders []string, antiContexts []string) []string {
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

	for _, p := range originalPayloads {
		smart = append(smart, p)
	}

	if len(smart) > maxCount && maxCount > 0 {
		return smart[:maxCount]
	}
	return smart
}

// calculateConfidence tính toán độ tin cậy của phát hiện (Layer 2)
func calculateConfidence(xssCtx XSSContext, isEscaped bool) float64 {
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
	var baselineStatusCode int
	baseReq, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
	if baseReq != nil {
		setupXSSRequest(baseReq, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u, "", nil)
		respB, errB := doRequestWithRetry(ctx, client, baseReq, limiter)
		if errB == nil && respB != nil {
			baselineStatusCode = respB.StatusCode
			respB.Body.Close()
		}
	}

	if baselineStatusCode != 200 && baselineStatusCode != 0 {
		l.Debug("XSS skipping endpoint due to non-200 baseline", zap.String("url", baseURL), zap.Int("status", baselineStatusCode))
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)

	// --- [PHASE 1: PARAMETER FUZZING (URL & BODY)] ---
	type bestVuln struct {
		confidence float64
		vuln       domain.Vulnerability
	}
	bestVulns := make(map[string]*bestVuln)

	// [LAYER 0: BATCH ECHO CHECK] - Chia lô (Chunking) an toàn tuyệt đối (Chuẩn Enterprise F1)
	reflectedParams := make(map[string]bool)

	var targetKeys []string
	for pName, v := range fuzzTargets {
		if len(v) > 0 {
			targetKeys = append(targetKeys, pName)
		}
	}

	const batchSize = 15 // Giới hạn 15 tham số mỗi request
	for i := 0; i < len(targetKeys); i += batchSize {
		end := i + batchSize
		if end > len(targetKeys) {
			end = len(targetKeys)
		}
		batchKeys := targetKeys[i:end]

		reqE, _ := http.NewRequestWithContext(ctx, ep.Method, baseURL, nil)
		eValues := url.Values{}
		batchMarkers := make(map[string]string) // Chỉ chứa marker của lô HIỆN TẠI

		// Dựng request cho lô hiện tại
		for k, v := range fuzzTargets {
			isFuzzedInBatch := false
			for _, bk := range batchKeys {
				if k == bk {
					isFuzzedInBatch = true
					break
				}
			}

			if isFuzzedInBatch {
				marker := "AG_E_" + uuid.New().String()[:6]
				batchMarkers[k] = marker // Chỉ lưu vào Map nội bộ của lô này
				eValues.Set(k, marker)
			} else if len(v) > 0 {
				eValues.Set(k, v[0]) // Các tham số ngoài lô này giữ giá trị gốc
			}
		}

		setupXSSRequest(reqE, ep.Method, eValues, ep.PayloadFormat, allCookies, u, "", nil)
		respE, errE := doRequestWithRetry(ctx, client, reqE, limiter)
		if errE == nil && respE != nil {
			bodyBytes, _ := io.ReadAll(respE.Body)
			respE.Body.Close()
			bodyStr := toUTF8(bodyBytes, respE.Header.Get("Content-Type"))

			// Quét xem Marker nào của LÔ NÀY xuất hiện trong body
			lowerBodyStr := strings.ToLower(bodyStr)
			for pName, marker := range batchMarkers {
				if strings.Contains(lowerBodyStr, strings.ToLower(marker)) {
					reflectedParams[pName] = true // Đánh dấu vào danh sách tổng
				}
			}
			
			// Giải phóng RAM ngay lập tức
			bodyBytes = nil
			bodyStr = ""
		}
	}

	for paramName, paramValues := range fuzzTargets {
		// [BẢN VÁ KIẾN TRÚC]: Xóa bỏ việc Block từ trứng nước. 
		// Cho phép Layer 1 (Probe) có cơ hội gánh team nếu Layer 0 thất bại do sai cấu trúc Form.
		// (Chốt chặn thực sự nằm ở sau bước Probe bên dưới)

		if ctx.Err() != nil {
			goto WaitAndReturn
		}
		if len(paramValues) == 0 {
			continue
		}

		// [LAYER 1: PROBE & CONTEXT DETECTION]
		probe := "X" + uuid.New().String()[:4] + "<>\"'"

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
			setupXSSRequest(reqP, ep.Method, pValues, ep.PayloadFormat, allCookies, u, paramName, rule.Encoders)
			respP, errP := doRequestWithRetry(ctx, client, reqP, limiter)
			if errP == nil && respP != nil {
				pBody, _ := io.ReadAll(respP.Body)
				respP.Body.Close()
				bodyStr := toUTF8(pBody, respP.Header.Get("Content-Type"))
				wireProbe := url.QueryEscape(probe)
				xssCtx = isXSSReflected(bodyStr, probe, wireProbe)
				// [BẢN VÁ]: Giải phóng RAM
				pBody = nil
				bodyStr = ""
			}
		}

		// [BẢN VÁ KIẾN TRÚC]: Nếu Layer 0 đã xác nhận có phản xạ, ta BẮT BUỘC PHẢI FUZZ!
		// Bỏ qua cờ IsEntity. Kể cả khi Server cố tình encode (Entity/Escape),
		// ta vẫn xả Fuzzing Payload để xem WAF/Sanitizer của họ có bị lủng (Bypass) hay không.
		if !xssCtx.Reflected && !reflectedParams[paramName] {
			continue
		}

		// [LAYER 2: SMART PAYLOAD GENERATION]
		limitPayloads := opts.MaxPayloads
		if xssCtx.IsEscaped && xssCtx.Type != "script" && xssCtx.Type != "event" && xssCtx.Type != "javascript_protocol" && xssCtx.Type != "broken_context" {
			maxXssSafe := opts.MaxXssSafeCapping
			if maxXssSafe <= 0 {
				maxXssSafe = 5
			}
			limitPayloads = maxXssSafe
		}
		activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, limitPayloads, rule.Encoders, rule.AntiContexts)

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
					setupXSSRequest(req, ep.Method, pValues, ep.PayloadFormat, allCookies, u, pName, rule.Encoders)

					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					contentType := resp.Header.Get("Content-Type")
					resp.Body.Close()
					bodyStr := toUTF8(bodyBytes, contentType)

					isVuln := false
					evidence := ""
					severity := rule.Severity
					confidence := 0.0

					nosniff := strings.ToLower(resp.Header.Get("X-Content-Type-Options")) == "nosniff"
					isJSON := strings.Contains(strings.ToLower(contentType), "json")
					isXML := strings.Contains(strings.ToLower(contentType), "xml")

					// [BẢN VÁ]: Chỉ quét JSON/XML nếu thiếu Header phòng thủ nosniff (Chống MIME Sniffing XSS)
					isInterestingContent := strings.Contains(strings.ToLower(contentType), "text/") ||
						contentType == "" ||
						((isJSON || isXML) && !nosniff)

					resMatch := XSSContext{Type: "unknown"}
					if isInterestingContent {
						wirePayload := url.QueryEscape(payload)
						resMatch = isXSSReflected(bodyStr, payload, wirePayload)
						lowerPayload := strings.ToLower(payload)
						if resMatch.Reflected && !resMatch.IsEntity {
							if !currentCtx.InSafeTag || strings.Contains(lowerPayload, "</") {
								isVuln = true
								confidence = calculateConfidence(resMatch, resMatch.IsEscaped)
								evidence = fmt.Sprintf("Payload: %s | Evidence: [Confidence: %.2f] Reflected XSS on Page (%s)", payload, confidence, resMatch.Type)
								if resMatch.Type == "event" || resMatch.Type == "javascript_protocol" || resMatch.Type == "broken_context" {
									severity = "Critical"
								} else if resMatch.Type == "script" {
									severity = "High"
								}
							}
						}
					}

					if isVuln {
						mu.Lock()
						existing, exists := bestVulns[pName]
						if !exists || confidence > existing.confidence {
							l.Info(fmt.Sprintf("[VULN_FOUND] XSS | Confidence: %.2f | Type: %s", confidence, resMatch.Type),
								zap.String("url", ep.URL),
								zap.String("scan_id", scanID.String()))
							bestVulns[pName] = &bestVuln{
								confidence: confidence,
								vuln: domain.Vulnerability{
									ID:         uuid.New(),
									ScanID:     scanID,
									Type:       rule.Type,
									CWE:        rule.CWE,
									Severity:   severity,
									Confidence: confidence,
									Context:    resMatch.Type,
									URL:        ep.URL,
									Parameter:  pName,
									Payload:    payload,
									Evidence:   evidence,
									CreatedAt:  time.Now(),
								},
							}
						}
						mu.Unlock()
					}

					// [BẢN VÁ]: Giải phóng RAM lập tức (Garbage Collection Helper)
					bodyBytes = nil
					bodyStr = ""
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
			setupXSSRequest(reqP, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u, "", nil)
			respP, errP := doRequestWithRetry(ctx, client, reqP, limiter)
			if errP == nil && respP != nil {
				pBody, _ := io.ReadAll(respP.Body)
				respP.Body.Close()
				bodyStr := toUTF8(pBody, respP.Header.Get("Content-Type"))
				wireProbe := url.QueryEscape(probe)
				xssCtx = isXSSReflected(bodyStr, probe, wireProbe)
			}
		}

		// [BẢN VÁ KIẾN TRÚC]: Ép buộc Fuzzing nếu Probe có phản hồi, bất chấp bị encode hay không
		if !xssCtx.Reflected {
			continue
		}

		maxSecondary := opts.MaxSecondaryCapping
		if maxSecondary <= 0 {
			maxSecondary = 5
		}
		activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, maxSecondary, rule.Encoders, rule.AntiContexts)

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
					setupXSSRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, fuzzCookies, u, "", nil)

					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					contentType := resp.Header.Get("Content-Type")
					resp.Body.Close()
					bodyStr := toUTF8(bodyBytes, contentType)

					isVuln := false
					evidence := ""
					severity := rule.Severity
					confidence := 0.0

					nosniff := strings.ToLower(resp.Header.Get("X-Content-Type-Options")) == "nosniff"
					isJSON := strings.Contains(strings.ToLower(contentType), "json")
					isXML := strings.Contains(strings.ToLower(contentType), "xml")

					isInterestingContent := strings.Contains(strings.ToLower(contentType), "text/") ||
						contentType == "" ||
						((isJSON || isXML) && !nosniff)

					resMatch := XSSContext{Type: "unknown"}
					if isInterestingContent {
						wirePayload := url.QueryEscape(payload)
						resMatch = isXSSReflected(bodyStr, payload, wirePayload)
						lowerPayload := strings.ToLower(payload)

						if resMatch.Reflected && !resMatch.IsEntity {
							if !currentCtx.InSafeTag || strings.Contains(lowerPayload, "</") {
								isVuln = true
								confidence = calculateConfidence(resMatch, resMatch.IsEscaped)
								evidence = fmt.Sprintf("[Confidence: %.2f] Reflected XSS via Cookie (%s)", confidence, resMatch.Type)
								// [ENTERPRISE STANDARD]: Severity không đổi dựa trên confidence
								if resMatch.Type == "event" || resMatch.Type == "javascript_protocol" || resMatch.Type == "broken_context" {
									severity = "Critical"
								} else {
									severity = "High"
								}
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
									Severity: severity, Confidence: confidence, Context: resMatch.Type,
									URL: ep.URL, Parameter: cName + " (Cookie)",
									Payload: payload, Evidence: evidence, CreatedAt: time.Now(),
								},
							}
						}
						mu.Unlock()
					}

					// [BẢN VÁ]: Giải phóng RAM lập tức
					bodyBytes = nil
					bodyStr = ""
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
			setupXSSRequest(reqP, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u, "", nil)
			reqP.Header.Set(hName, probe)
			respP, errP := doRequestWithRetry(ctx, client, reqP, limiter)
			if errP == nil && respP != nil {
				pBody, _ := io.ReadAll(respP.Body)
				respP.Body.Close()
				bodyStr := toUTF8(pBody, respP.Header.Get("Content-Type"))
				wireProbe := url.QueryEscape(probe)
				xssCtx = isXSSReflected(bodyStr, probe, wireProbe)
			}
		}

		// [BẢN VÁ KIẾN TRÚC]: Ép buộc Fuzzing nếu Probe có phản hồi, bất chấp bị encode hay không
		if !xssCtx.Reflected {
			continue
		}

		maxSecondary := opts.MaxSecondaryCapping
		if maxSecondary <= 0 {
			maxSecondary = 5
		}
		activePayloads := generateSmartPayloads(xssCtx, rule.Payloads, maxSecondary, rule.Encoders, rule.AntiContexts)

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
					setupXSSRequest(req, ep.Method, fuzzTargets, ep.PayloadFormat, allCookies, u, "", nil)
					req.Header.Set(hName, finalValue)

					resp, err := doRequestWithRetry(ctx, client, req, limiter)
					if err != nil {
						return
					}

					bodyBytes, _ := io.ReadAll(resp.Body)
					contentType := resp.Header.Get("Content-Type")
					resp.Body.Close()
					bodyStr := toUTF8(bodyBytes, contentType)

					isVuln := false
					evidence := ""
					severity := rule.Severity
					confidence := 0.0

					nosniff := strings.ToLower(resp.Header.Get("X-Content-Type-Options")) == "nosniff"
					isJSON := strings.Contains(strings.ToLower(contentType), "json")
					isXML := strings.Contains(strings.ToLower(contentType), "xml")

					isInterestingContent := strings.Contains(strings.ToLower(contentType), "text/") ||
						contentType == "" ||
						((isJSON || isXML) && !nosniff)
					resMatch := XSSContext{Type: "unknown"}
					if isInterestingContent {
						wirePayload := url.QueryEscape(payload)
						resMatch = isXSSReflected(bodyStr, payload, wirePayload)
						lowerPayload := strings.ToLower(payload)

						if resMatch.Reflected && !resMatch.IsEntity {
							if !currentCtx.InSafeTag || strings.Contains(lowerPayload, "</") {
								isVuln = true
								confidence = calculateConfidence(resMatch, resMatch.IsEscaped)
								evidence = fmt.Sprintf("[Confidence: %.2f] Reflected XSS via Header (%s)", confidence, resMatch.Type)

								if resMatch.Type == "event" || resMatch.Type == "javascript_protocol" || resMatch.Type == "broken_context" {
									severity = "Critical"
								} else {
									severity = "High"
								}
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
									Severity: severity, Confidence: confidence, Context: resMatch.Type,
									URL: ep.URL, Parameter: hName + " (Header)",
									Payload: payload, Evidence: evidence, CreatedAt: time.Now(),
								},
							}
						}
						mu.Unlock()
					}

					// [BẢN VÁ]: Giải phóng RAM lập tức
					bodyBytes = nil
					bodyStr = ""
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

func setupXSSRequest(req *http.Request, method string, params url.Values, format string, cookies map[string]string, u *url.URL, pName string, encoders []string) {
	req.Header.Set("User-Agent", util.GetRandomUserAgent())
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
