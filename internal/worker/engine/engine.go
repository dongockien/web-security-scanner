package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker/pool"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/crawler"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/dongockien/web-security-scanner/pkg/scanner"
	"github.com/dongockien/web-security-scanner/pkg/swagger"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/time/rate"
)

type ScanConfig struct {
	Cookies      map[string]string `json:"cookies"`
	ExcludePaths []string          `json:"exclude_paths"`
	RPS          int               `json:"rate_limit"`
	ScanType     string            `json:"scan_type"`
	IgnoreRobots bool              `json:"ignore_robots"`
	SafeMode           bool              `json:"safe_mode"`
	DeduplicateHeaders bool              `json:"deduplicate_headers"`
	HeaderZoneDepth    int               `json:"header_zone_depth"`
	FuzzStrategy       string            `json:"fuzz_strategy"`
	FastPayloadCount      int               `json:"fast_payload_count"` // Mới: Cấu hình số lượng payload cho mode Fast
	DifferentialThreshold float64           `json:"differential_threshold"`
	Login                 *LoginConfig      `json:"login,omitempty"`
}
type LoginConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}
type ScanEngine struct {
	repo     repository.ScanRepository
	producer kafka.Producer
	cfg      *config.Config
	l        *zap.Logger
}

func NewScanEngine(repo repository.ScanRepository, producer kafka.Producer, cfg *config.Config) *ScanEngine {
	return &ScanEngine{
		repo:     repo,
		producer: producer,
		cfg:      cfg,
		l:        logger.Named("engine"),
	}
}

func (e *ScanEngine) Run(ctx context.Context, scanID uuid.UUID, targetURL string, configStr string) error {
	e.l.Info("Bắt đầu xử lý Scan", zap.String("scan_id", scanID.String()))
	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusInProgress)

	var scanCfg ScanConfig
	if configStr != "" && configStr != "{}" {
		if err := json.Unmarshal([]byte(configStr), &scanCfg); err != nil {
			e.l.Warn("Lỗi parse Scan Config, bỏ qua config", zap.Error(err))
		}
	}

	// if scanCfg.ScanType != "api" { // Swagger API không dùng Cookie session nên ta bỏ qua
	// 	if !e.isSessionValid(targetURL, scanCfg.Cookies) {
	// 		logger.Log.Error("Engine: Session/Cookie không hợp lệ hoặc đã bị DVWA đăng xuất! Hủy phiên quét.")
	// 		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
	// 		return fmt.Errorf("authentication failed: cookie expired")
	// 	}
	// 	logger.Log.Info("Engine: Session hợp lệ, vượt qua chốt chặn an ninh!")
	// }
	if scanCfg.Login != nil && scanCfg.ScanType != "api" {
		e.l.Info("Kích hoạt Auto-Login tự động...", zap.String("login_url", scanCfg.Login.URL))
		newCookies, err := e.performLogin(ctx, scanCfg.Login)

		if err != nil {
			e.l.Error("Auto-Login thất bại, Hủy phiên quét!", zap.Error(err))
			_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
			return err
		}

		e.l.Info("Authentication successful. New session context captured.")

		// Gộp cookie mới vào cấu hình cũ (để giữ lại cái security=low)
		if scanCfg.Cookies == nil {
			scanCfg.Cookies = make(map[string]string)
		}
		for k, v := range newCookies {
			scanCfg.Cookies[k] = v
		}
	}

	// Sau khi Auto-login xong, ta mới check chốt chặn an ninh lần cuối
	if scanCfg.ScanType != "api" {
		if !e.isSessionValid(targetURL, scanCfg.Cookies) {
			logger.Log.Error("Engine: Session/Cookie không hợp lệ hoặc đã bị DVWA đăng xuất! Hủy phiên quét.")
			_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
			return fmt.Errorf("authentication failed: cookie expired")
		}
		logger.Log.Info("Engine: Session hợp lệ, vượt qua chốt chặn an ninh!")
	}
	limitRPS := scanCfg.RPS
	if limitRPS <= 0 {
		limitRPS = 10
	}
	limiter := rate.NewLimiter(rate.Limit(limitRPS), limitRPS)

	var endpoints []domain.Endpoint
	var err error

	// LOGIC ĐIỀU PHỐI: Kiểm tra ScanType
	if scanCfg.ScanType == "api" {
		logger.Log.Info("Engine: Chế độ quét API (Swagger/OpenAPI)", zap.String("target", targetURL))

		endpoints, err = swagger.ParseOpenAPI(ctx, targetURL, scanID.String())
	} else {
		logger.Log.Info("Engine: Chế độ quét Web (Crawler)", zap.String("target", targetURL))
		endpoints, err = crawler.RunCrawler(targetURL, 2, scanID.String(), scanCfg.Cookies, scanCfg.ExcludePaths, scanCfg.IgnoreRobots)
	}

	if err != nil {
		logger.Log.Error("Engine: Lỗi thu thập dữ liệu mục tiêu (Crawl/Swagger Error)", 
			zap.String("scan_id", scanID.String()),
			zap.String("target", targetURL),
			zap.Error(err))
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
		return err
	}

	totalEndpoints := len(endpoints)
	logger.Log.Info("Engine: Thu thập bề mặt tấn công hoàn tất", zap.Int("total_endpoints_found", totalEndpoints))

	if totalEndpoints == 0 {
		_ = e.repo.UpdateScanSummary(ctx, scanID.String(), 0, 0)
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)
		return nil
	}

	sqliRule, err := scanner.LoadRuleFromFile("rules/sqli.json")
	if err != nil {
		logger.Log.Error("CRITICAL: KHÔNG THỂ LOAD SQLI RULE (Kiểm tra đường dẫn)", zap.Error(err))
		sqliRule = &scanner.ScanRule{}
	}

	xssRule, err := scanner.LoadRuleFromFile("rules/xss.json")
	if err != nil {
		logger.Log.Error("CRITICAL: KHÔNG THỂ LOAD XSS RULE (Kiểm tra đường dẫn)", zap.Error(err))
		xssRule = &scanner.ScanRule{}
	}

	headerRule, err := scanner.LoadHeaderRuleFromFile("rules/headers.json")
	if err != nil {
		logger.Log.Error("CRITICAL: KHÔNG THỂ LOAD HEADERS RULE (Kiểm tra đường dẫn)", zap.Error(err))
		headerRule = &scanner.HeaderRule{}
	}
	sqliTimeRule, _ := scanner.LoadRuleFromFile("rules/sqli_timebased.json")
	infoRule, _ := scanner.LoadRuleFromFile("rules/info_leak.json")
	// CƠ CHẾ CHECKPOINT (AUTO-SAVE)
	checkpointKey := fmt.Sprintf("scan:%s:completed", scanID.String())

	completedHashes, _ := myredis.Client.SMembers(ctx, checkpointKey).Result()
	completedMap := make(map[string]bool)
	for _, hash := range completedHashes {
		completedMap[hash] = true
	}


	var pendingEndpoints []domain.Endpoint
	for _, ep := range endpoints {
		if !completedMap[ep.GenerateHash()] {
			//  (SAFE MODE)
			// Nếu SafeMode bật từ config, cấm tuyệt đối việc Fuzzing vào các cổng POST, PUT, DELETE
			if scanCfg.SafeMode && ep.IsMutating {
				logger.Log.Debug("Engine: [Safe Mode] Bỏ qua endpoint có khả năng thay đổi dữ liệu", zap.String("url", ep.URL), zap.String("method", ep.Method))
				continue
			}
			pendingEndpoints = append(pendingEndpoints, ep)
		}
	}
	totalPending := len(pendingEndpoints)
	logger.Log.Info("Engine: Trạng thái Checkpoint",
		zap.Int("total_endpoints", totalEndpoints),
		zap.Int("already_completed", totalEndpoints-totalPending),
		zap.Int("pending_to_scan", totalPending))

	if totalPending == 0 {
		logger.Log.Info("Engine: Mọi Endpoint đều đã được quét từ phiên trước. Hoàn tất sớm!")
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)
		return nil
	}

	numWorkers := 10
	if totalPending < numWorkers {
		numWorkers = totalPending
	}

	logger.Log.Info("Engine: Bắt đầu phân phối Job vào Global Pool", zap.Int("endpoints", totalPending))

	resultCh := make(chan pool.Result, totalPending)

	// [ULTIMATE FIX]: Không dùng close(resultCh). Vì dung lượng buffer = totalPending,
	// các Worker sẽ không bao giờ bị chặn. GC sẽ tự dọn dẹp khi Run() thoát.



	// [BẢN VÁ CHIẾN LƯỢC]: Xử lý cấu hình Khử trùng lặp Header
	// Nếu trong yêu cầu Scan không nói gì, ta dùng mặc định từ hệ thống (.env)
	// Lưu ý: Ta kiểm tra configStr để biết người dùng có truyền vào hay không
	if !strings.Contains(configStr, "deduplicate_headers") {
		scanCfg.DeduplicateHeaders = e.cfg.DeduplicateHeaders
	}
	if scanCfg.DifferentialThreshold <= 0 {
		scanCfg.DifferentialThreshold = 0.05 // Default 5%
	}

	go func() {
		// Ném toàn bộ bề mặt tấn công vào Global Pool
		for _, ep := range pendingEndpoints {
			// Kiểm tra liên tục xem có nhận được lệnh Dừng không, nếu có thì ngưng đẩy Job
			if ctx.Err() != nil {
				logger.Log.Warn("Engine: Phát hiện tín hiệu dừng, ngừng đưa Job vào Pool")
				break
			}

			maxP := 0
			if strings.ToLower(scanCfg.FuzzStrategy) == "fast" {
				maxP = scanCfg.FastPayloadCount
				if maxP <= 0 {
					maxP = 5 // Default nếu không cấu hình
				}
				logger.Log.Debug("ScanEngine: Fast mode active", zap.Int("max_payloads", maxP), zap.String("strategy", scanCfg.FuzzStrategy))
			}

			pool.GlobalPool.AddJob(pool.Job{
				ScanID:             scanID,
				Endpoint:           ep,
				Cookies:            scanCfg.Cookies,
				SqliRule:           sqliRule,
				XssRule:            xssRule,
				HeaderRule:         headerRule,
				SqliTimeRule:       sqliTimeRule,
				InfoRule:           infoRule,
				ResultCh:           resultCh,
				Ctx:                ctx,
				FuzzStrategy:       scanCfg.FuzzStrategy,
				MaxPayloads:        maxP,
				HeaderZoneDepth:    scanCfg.HeaderZoneDepth,
				Limiter:            limiter,
				DeduplicateHeaders: scanCfg.DeduplicateHeaders,
				DifferentialThreshold: scanCfg.DifferentialThreshold,
			})
		}
	}()

	var totalVulns atomic.Int64
	var dbWg sync.WaitGroup

	// [ENTERPRISE FIX]: Đứng chờ Worker trong Global Pool làm xong (Thêm Short-circuit)
	for i := 0; i < totalPending; i++ {
		select {
		case <-ctx.Done():
			// [PAUSE/RESUME FIX]: Kiểm tra xem là lệnh PAUSE hay ABORT thật sự
			status, _ := e.repo.GetStatus(context.Background(), scanID.String())
			statusMsg := "ABORTED"
			if status == domain.StatusPaused {
				statusMsg = "PAUSED"
			}

			logger.Log.Warn("Engine: Tiến trình tạm dừng/hủy từ Gateway", zap.String("reason", statusMsg))
			
			_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID:    scanID,
				Type:      "system-status",
				Severity:  "info",
				Message:   statusMsg,
				Timestamp: time.Now(),
			})
			
			dbWg.Wait() 
			return context.Canceled
		case result := <-resultCh:
			// [METRICS]: Đếm tổng số Findings (bao gồm cả trùng lặp) để quản trị viên thấy sức mạnh của Scanner
			metrics.VulnerabilitiesFindingsTotal.Add(float64(len(result.Vulnerabilities)))

			for _, v := range result.Vulnerabilities {
				vulnToSave := v
				logger.Log.Info("Engine: Fuzzer phát hiện lỗ hổng",
					zap.String("type", vulnToSave.Type),
					zap.String("severity", vulnToSave.Severity),
					zap.String("url", vulnToSave.URL),
					zap.String("param", vulnToSave.Parameter),
					zap.String("payload", vulnToSave.Payload),
				)

					dbWg.Add(1)
					go func(v domain.Vulnerability) {
						defer dbWg.Done()
						err := e.repo.CreateVulnerability(ctx, &v)
						if err != nil {
							if pqErr, ok := err.(*pq.Error); ok && pqErr.Code == "23505" {
								e.l.Debug("Bỏ qua lỗ trùng lặp")
							} else {
								e.l.Error("Lỗi System khi lưu Database", zap.Error(err))
							}
						} else {
							totalVulns.Add(1)
							metrics.VulnerabilitiesSavedTotal.Inc()
							metrics.VulnerabilitiesTotalBySeverity.WithLabelValues(v.Severity, v.Type).Inc()

							e.l.Info("Lưu DB thành công", zap.String("vuln_id", v.ID.String()))

							sevLower := strings.ToLower(v.Severity)
							if sevLower == "high" || sevLower == "critical" || sevLower == "medium" || sevLower == "low" || sevLower == "info" {
								vulnEvent := domain.VulnerabilityEvent{
									ScanID:    scanID,
									Type:      v.Type,
									Severity:  v.Severity,
									Confidence: v.Confidence,
									Context:    v.Context,
									URL:       v.URL,
									Parameter: v.Parameter,
									Payload:   v.Payload,
									Message:   "CẢNH BÁO: Phát hiện " + v.Type + " tại tham số [" + v.Parameter + "]",
									Timestamp: time.Now(),
								}
								_ = e.producer.PublishMessage("vuln-events", vulnEvent)
							}
						}
					}(vulnToSave)
				}
				myredis.Client.SAdd(ctx, checkpointKey, result.Endpoint.GenerateHash())
				myredis.Client.Expire(ctx, checkpointKey, 7*24*time.Hour)

				// [ENTERPRISE TERMINAL STANDARD]: Chỉ log tiến độ theo Batch (mỗi 5 endpoints)
				// Tránh spam log quá mức trên Terminal, giữ màn hình sạch sẽ.
				percent := float64(i+1) / float64(totalPending) * 100
				if (i+1)%5 == 0 || (i+1) == totalPending {
					e.l.Info("Tiến độ quét", 
						zap.String("progress", fmt.Sprintf("%d/%d Endpoints", i+1, totalPending)),
						zap.Float64("percent", percent),
					)
					
					// [FRONTEND PROGRESS]: Bắn Event đồng bộ cho Kafka
					_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
						ScanID:    scanID,
						Type:      "scan-progress",
						Severity:  "info",
						Message:   fmt.Sprintf("%.1f%% (%d/%d Endpoints)", percent, i+1, totalPending),
						Timestamp: time.Now(),
					})
				}
			}
		}
	dbWg.Wait() // [ENTERPRISE]: Chờ tất cả các luồng ghi DB song song hoàn tất
	totalV := int(totalVulns.Load())

	e.l.Info("Hoàn thành quét lỗ hổng", zap.Int("total_vulnerabilities_saved", totalV))

	_ = e.repo.UpdateScanSummary(ctx, scanID.String(), totalEndpoints, totalV)
	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)

	// [FIX BẮN EVENT COMPLETED]
	_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
		ScanID:    scanID,
		Type:      "system-status",
		Severity:  "info",
		Message:   "COMPLETED",
		Timestamp: time.Now(),
	})

	// CHỈ XÓA CHECKPOINT KHI ĐÃ QUÉT XONG 100% THÀNH CÔNG
	myredis.Client.Del(context.Background(), checkpointKey)

	return nil
}

func (e *ScanEngine) isSessionValid(targetURL string, cookies map[string]string) bool {
	if len(cookies) == 0 {
		return true
	}
	// client := &http.Client{
	// 	Timeout: 5 * time.Second,
	// 	CheckRedirect: func(req *http.Request, via []*http.Request) error {
	// 		return http.ErrUseLastResponse
	// 	},
	// }
	client := httpclient.GlobalClient
	req, _ := http.NewRequest("GET", targetURL, nil)
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		loc := resp.Header.Get("Location")
		if strings.Contains(strings.ToLower(loc), "login") {
			return false
		}
	}
	if resp.StatusCode == http.StatusOK {
		bodyBytes, err := io.ReadAll(resp.Body)

		if err == nil {
			bodyStr := strings.ToLower(string(bodyBytes))
			if strings.Contains(bodyStr, "type=\"password\"") || strings.Contains(bodyStr, "name=\"password\"") {
				return false
			}
		}
	}
	return true
}

// performLogin: Thực hiện kịch bản GET (lấy CSRF token) -> POST (Đăng nhập)
func (e *ScanEngine) performLogin(ctx context.Context, loginCfg *LoginConfig) (map[string]string, error) {
	// 1. Dùng CookieJar để tự động quản lý Session (PHPSESSID) giống trình duyệt
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})

	// 2. Tạo Client tạm thời tích hợp Jar và Transport từ Global
	client := &http.Client{
		Jar:       jar,
		Timeout:   15 * time.Second,
		Transport: httpclient.GlobalClient.Transport,
	}

	// PHA 1: TRUY CẬP TRANG ĐỂ LẤY TOKEN CSRF
	reqGet, _ := http.NewRequestWithContext(ctx, "GET", loginCfg.URL, nil)
	respGet, err := client.Do(reqGet)
	if err != nil {
		return nil, fmt.Errorf("lỗi truy cập trang login: %v", err)
	}
	defer respGet.Body.Close()

	bodyBytes, _ := io.ReadAll(respGet.Body)
	bodyString := string(bodyBytes)

	userToken := ""
	re := regexp.MustCompile(`name=['"]user_token['"]\s*value=['"]([^'"]+)['"]`)
	matches := re.FindStringSubmatch(bodyString)
	if len(matches) > 1 {
		userToken = matches[1]
		e.l.Debug("Auto-Login: Bóc tách thành công CSRF Token", zap.String("token", userToken))
	}

	// PHA 2: BẮN FORM ĐĂNG NHẬP
	form := url.Values{}
	form.Add("username", loginCfg.Username)
	form.Add("password", loginCfg.Password)
	form.Add("Login", "Login")
	if userToken != "" {
		form.Add("user_token", userToken)
	}

	// [QUAN TRỌNG]: Chặn Client tự động nhảy trang để ta bắt mã 302/303 xác nhận login
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	reqPost, _ := http.NewRequestWithContext(ctx, "POST", loginCfg.URL, strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	respPost, err := client.Do(reqPost)
	if err != nil {
		return nil, fmt.Errorf("lỗi POST đăng nhập: %v", err)
	}
	defer respPost.Body.Close()

	// Nếu trả về 200, kiểm tra xem có thông báo lỗi "Login failed" không
	if respPost.StatusCode == http.StatusOK {
		loginBody, _ := io.ReadAll(respPost.Body)
		bodyStr := strings.ToLower(string(loginBody))
		if strings.Contains(bodyStr, "login failed") || strings.Contains(bodyStr, "user_token") {
			return nil, fmt.Errorf("đăng nhập thất bại (Server trả về 200 kèm form login)")
		}
		// Một số app trả 200 khi thành công, ta vẫn chấp nhận
	} else if respPost.StatusCode != http.StatusFound && respPost.StatusCode != http.StatusSeeOther && respPost.StatusCode != http.StatusTemporaryRedirect {
		return nil, fmt.Errorf("server không phản hồi chuyển hướng (302/303). HTTP Code: %d", respPost.StatusCode)
	}

	loc := respPost.Header.Get("Location")
	if loc != "" {
		e.l.Debug("Auto-Login: Login thành công, đang điều hướng", zap.String("Location", loc))
		if strings.Contains(strings.ToLower(loc), "login") {
			return nil, fmt.Errorf("đăng nhập thất bại (Bị điều hướng ngược về trang login)")
		}
	}

	// Trích xuất toàn bộ cookie từ Jar để trả về cho Scanner chính
	parsedURL, _ := url.Parse(loginCfg.URL)
	extractedCookies := make(map[string]string)
	for _, c := range jar.Cookies(parsedURL) {
		extractedCookies[c.Name] = c.Value
	}

	return extractedCookies, nil
}
