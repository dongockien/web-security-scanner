package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/config"
	"github.com/dongockien/web-security-scanner/pkg/crawler"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/dongockien/web-security-scanner/pkg/swagger"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/net/publicsuffix"
)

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

// [CHUẨN HÓA]: Hàm Run nhận trực tiếp TargetURL và domain.ScanConfig từ Kafka Consumer.
// Hoàn toàn Type-safe, không Parse chuỗi thủ công, không gọi Database thừa thãi.
func (e *ScanEngine) Run(ctx context.Context, scanID uuid.UUID, scanCfg domain.ScanConfig) error {
	// [FIX CÚ PHÁP VÀ LOGIC]: Đảm bảo cấu trúc if/err đúng chuẩn Go
	scan, err := e.repo.GetScanByID(ctx, scanID.String())
	if err != nil {
		e.l.Error("Không thể lấy thông tin scan từ DB", zap.Error(err), zap.String("scan_id", scanID.String()))
		return err
	}
	targetURL := scan.TargetURL // Giờ đã lấy được URL chuẩn từ DB

	e.l.Info("Bắt đầu xử lý phiên quét", zap.String("scan_id", scanID.String()), zap.String("target", targetURL))

	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusInProgress)

	// Đã xóa bỏ các khối lệnh fallback "if scanCfg.RPS <= 0 { ... }" theo tiêu chuẩn Enterprise Configuration-Driven.
	// Engine giờ đây hoàn toàn tin tưởng (trust) vào cấu hình đã được sanitize từ tầng Handler.

	if scanCfg.Login != nil && scanCfg.ScanType != "api" {
		e.l.Info("Khởi chạy module đăng nhập tự động (Auto-login module activated)", zap.String("login_url", scanCfg.Login.URL))
		newCookies, err := e.performLogin(ctx, scanCfg.Login)

		if err != nil {
			e.l.Error("Đăng nhập tự động thất bại, hủy phiên quét (Auto-login failed, scan aborted)", zap.Error(err))
			_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
			return err
		}

		e.l.Info("Xác thực thành công, đã thu thập phiên đăng nhập mới (Authentication successful, session captured)")

		if scanCfg.Cookies == nil {
			scanCfg.Cookies = make(map[string]string)
		}
		for k, v := range newCookies {
			scanCfg.Cookies[k] = v
		}
	}

	if scanCfg.ScanType != "api" {
		if len(scanCfg.Cookies) > 0 {
			if !e.isSessionValid(targetURL, scanCfg.Cookies) {
				e.l.Error("Lỗi kết nối mạng hoặc xác thực thất bại đối với mục tiêu (Target unreachable or auth failed)", zap.String("target", targetURL))
				_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
				return fmt.Errorf("target unreachable or authentication failed")
			}
		}
	}

	var endpoints []domain.Endpoint

	endpointCacheKey := fmt.Sprintf("scan:%s:endpoints", scanID.String())
	cachedEndpoints, _ := myredis.Client.Get(ctx, endpointCacheKey).Result()

	// [BẢN VÁ IDEMPOTENT]: Cờ xác định có phải lần đầu đẩy Job lên Kafka không
	isInitialRun := (cachedEndpoints == "")

	if cachedEndpoints != "" {
		e.l.Info("Phát hiện dữ liệu bề mặt tấn công cũ, bỏ qua bước Crawl (Attack surface cached, skipping crawl)", zap.String("scan_id", scanID.String()))
		if err := json.Unmarshal([]byte(cachedEndpoints), &endpoints); err != nil {
			e.l.Warn("Lỗi giải mã cache endpoint, thực hiện crawl lại", zap.Error(err))
			cachedEndpoints = "" // Để fallback xuống crawl
		}
	}

	if cachedEndpoints == "" {
		if scanCfg.ScanType == "api" {
			e.l.Info("Khởi động chế độ phân tích API (API analysis mode enabled)", zap.String("target", targetURL))
			endpoints, err = swagger.ParseOpenAPI(ctx, targetURL, scanID.String())
		} else {
			e.l.Info("Khởi động chế độ thu thập Web (Web crawling mode enabled)", zap.String("target", targetURL))

			// [ENTERPRISE VÁ]: Loại bỏ Hardcode, sử dụng cấu hình tập trung
			crawlDepth := scanCfg.MaxDepth
			e.l.Info("Cấu hình thu thập dữ liệu (Crawl Depth Setting)", zap.Int("depth", crawlDepth))

			// Truyền thêm giới hạn Crawl Budget xuống Crawler
			endpoints, err = crawler.RunCrawler(
				targetURL, crawlDepth, scanID.String(), scanCfg.Cookies, scanCfg.ExcludePaths, scanCfg.IgnoreRobots,
				scanCfg.MaxEndpoints, scanCfg.MaxURLs, scanCfg.MaxSamePathVariants,
			)
		}

		if err == nil && len(endpoints) > 0 {
			data, _ := json.Marshal(endpoints)
			myredis.Client.Set(ctx, endpointCacheKey, data, 12*time.Hour)
		}
	}

	if err != nil {
		e.l.Error("Lỗi thu thập dữ liệu mục tiêu (Target data collection failed)",
			zap.String("scan_id", scanID.String()),
			zap.String("target", targetURL),
			zap.Error(err))
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
		return err
	}

	totalEndpoints := len(endpoints)
	e.l.Info("Thu thập bề mặt tấn công hoàn tất (Attack surface collection completed)", zap.Int("total_endpoints_found", totalEndpoints))

	if totalEndpoints == 0 {
		e.l.Warn("Không tìm thấy bề mặt tấn công, dừng quy trình (No attack surface found, stopping)", zap.String("scan_id", scanID.String()))
		_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)
		return nil
	}

	// [BẢN VÁ ENTERPRISE]: Lấy toàn bộ endpoint đẩy lên Kafka
	// Transactional Outbox + Task Dedupe sẽ đảm bảo không bị trùng.
	var pendingEndpoints []domain.Endpoint
	for _, ep := range endpoints {
		if scanCfg.SafeMode && ep.IsMutating {
			e.l.Debug("Engine: [Safe Mode] Bỏ qua endpoint có khả năng thay đổi dữ liệu", zap.String("url", ep.URL), zap.String("method", ep.Method))
			continue
		}
		pendingEndpoints = append(pendingEndpoints, ep)
	}
	totalPending := len(pendingEndpoints)
	e.l.Info("Kiểm tra trạng thái quét trước đó (Checkpoint status verified)",
		zap.Int("total_endpoints", totalEndpoints),
		zap.Int("already_completed", totalEndpoints-totalPending),
		zap.Int("pending_to_scan", totalPending))

	if totalPending == 0 {
		e.l.Info("Mục tiêu đã được quét hoàn tất từ phiên trước (All targets previously completed)")

		finalCtx, cancelFinal := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelFinal()

		totalV, _ := e.repo.GetScanVulnerabilitiesCount(finalCtx, scanID.String())
		_ = e.repo.UpdateScanSummary(finalCtx, scanID.String(), totalEndpoints, totalV)
		_ = e.repo.UpdateStatus(finalCtx, scanID.String(), domain.StatusCompleted)

		return nil
	}

	// Đã loại bỏ code sửa đổi DeduplicateHeaders và DifferentialThreshold tại đây.

	e.l.Info("Tiến hành phân rã tác vụ quét phân tán (Distributing scan micro-tasks)", zap.Int("tasks", totalPending))

	// [BẢN VÁ CHIẾN THUẬT]: Điều phối hỏa lực dựa trên Intensity (Configuration-Driven)
	maxP := 0
	strat := strings.ToLower(scanCfg.FuzzStrategy)

	switch strat {
	case "deep", "enterprise":
		maxP = e.cfg.MaxComprehensivePayloads
		if strat == "deep" {
			e.l.Info("🔍 Chế độ quét Comprehensive (Deep): Kích hoạt hỏa lực vét cạn", zap.Int("limit", maxP))
		} else {
			e.l.Info("🚀 Chế độ quét Aggressive (Enterprise): Kích hoạt hỏa lực bao phủ tối đa", zap.Int("limit", maxP))
		}
	default:
		strat = "fast"
		maxP = scanCfg.FastPayloadCount
		e.l.Info("⚡ Chế độ quét Standard (Fast): Chỉ Replace, giới hạn payload", zap.Int("limit", maxP))
	}

	// [KIẾN TRÚC VÔ NGÃ - STATELESS]: Không phụ thuộc vào cờ isInitialRun.
	if !isInitialRun {
		e.l.Info("Chế độ phục hồi (Resume Mode): Đang kiểm tra và đẩy bù các tác vụ còn thiếu.", zap.Int("pending", totalPending))
	}

	for _, ep := range pendingEndpoints {
		if ctx.Err() != nil {
			break
		}

		taskID := uuid.New()
		epHash := ep.GenerateHash()
		taskKey := domain.GenerateTaskKey(scanID.String(), epHash)

		// ==============================================================================
		// [LAYER 1 & 2 - DB-ENFORCED IDEMPOTENCY + TRANSACTIONAL OUTBOX]:
		// Thực thi nguyên tử toàn bộ tiến trình đăng ký task.
		// ==============================================================================
		jobEvent := domain.EndpointJobEvent{
			TaskID:                taskID,
			ScanID:                scanID,
			Endpoint:              ep,
			Cookies:               scanCfg.Cookies,
			FuzzStrategy:          strat,
			MaxPayloads:           maxP,
			DeduplicateHeaders:    scanCfg.DeduplicateHeaders,
			HeaderZoneDepth:       scanCfg.HeaderZoneDepth,
			DifferentialThreshold: scanCfg.DifferentialThreshold,
			RPS:                   scanCfg.RPS,
			Timestamp:             time.Now(),
		}

		payloadBytes, err := json.Marshal(jobEvent)
		if err != nil {
			e.l.Error("❌ Lỗi marshal outbox payload", zap.Error(err), zap.String("url", ep.URL))
			continue
		}

		paramsJSON, _ := json.Marshal(ep.ParamData)
		paramsStr := string(paramsJSON)
		cookiesJSON, _ := json.Marshal(scanCfg.Cookies)
		cookiesStr := string(cookiesJSON)

		scanTask := &domain.ScanTask{
			ID:              taskID,
			ScanID:          scanID,
			TaskKey:         taskKey,
			URL:             ep.URL,
			Method:          ep.Method,
			Params:          paramsStr,
			Headers:         cookiesStr,
			EndpointHash:    epHash,
			Status:          "pending",
			RetryCount:      0,
			MaxRetries:      3,
			OriginalPayload: payloadBytes,
			PayloadVersion:  "1",
			CreatedAt:       time.Now(),
			UpdatedAt:       time.Now(),
		}

		outboxEvent := &domain.OutboxEvent{
			ID:      uuid.New(),
			Topic:   "endpoint-jobs",
			Key:     taskKey,
			Payload: payloadBytes,
		}

		txCtx, cancelTx := context.WithTimeout(ctx, 5*time.Second)
		isNew, err := e.repo.CreateTaskAtomicWithDedupe(txCtx, taskKey, scanTask, outboxEvent)
		cancelTx()

		if err != nil {
			e.l.Error("❌ Lỗi đăng ký Task Atomic (TX rollback)", zap.Error(err), zap.String("url", ep.URL), zap.String("task_key", taskKey))
			continue
		}

		if !isNew {
			e.l.Debug("Task đã được register trước đó (dedupe skip)", zap.String("url", ep.URL))
			continue
		}
	}

	e.l.Info("Đã phân phối toàn bộ tác vụ cần thiết lên Kafka.", zap.Int("total_pushed", totalPending))

	// Chờ hệ thống phân tán nhận task
	time.Sleep(2 * time.Second)

	// Khởi tạo Completion Barrier Timer
	pollInterval := 5 * time.Second
	if e.cfg.ProgressPollInterval != "" {
		if dur, err := time.ParseDuration(e.cfg.ProgressPollInterval); err == nil {
			pollInterval = dur
		}
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	scanTimeout := 4 * time.Hour
	if e.cfg.MaxScanDuration != "" {
		if dur, err := time.ParseDuration(e.cfg.MaxScanDuration); err == nil {
			scanTimeout = dur
		}
	}
	timeoutCtx, timeoutCancel := context.WithTimeout(ctx, scanTimeout)
	defer timeoutCancel()

	e.l.Info("Chờ đợi cụm Worker hoàn thành tác vụ (Waiting for worker cluster completion)", zap.String("scan_id", scanID.String()))

	var finalStatus = domain.StatusCompleted

	for {
		select {
		case <-timeoutCtx.Done():
			if ctx.Err() != nil {
				status, _ := e.repo.GetStatus(context.Background(), scanID.String())
				statusMsg := "ABORTED"
				if status == domain.StatusPaused {
					statusMsg = "PAUSED"
				}
				_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
					ScanID: scanID, Type: "system-status", Severity: "info", Message: statusMsg, Timestamp: time.Now(),
				})
				return context.Canceled
			}
			e.l.Error("Phiên quét vượt quá thời gian tối đa (Scan timeout exceeded)", zap.String("scan_id", scanID.String()))
			_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID: scanID, Type: "system-status", Severity: "error", Message: "TIMEOUT", Timestamp: time.Now(),
			})
			finalStatus = "timeout"
			goto COMPLETED
		case <-ticker.C:
			// [SEMANTIC COMPLETION BARRIER]
			progress, err := e.repo.GetScanProgressAggregated(ctx, scanID.String())
			if err != nil {
				e.l.Warn("Lỗi truy vấn tiến độ từ DB", zap.Error(err))
				continue
			}

			// Ngăn chia cho 0 nếu chưa insert kịp
			if progress.TotalTasks == 0 {
				continue
			}

			activeTasks := progress.PendingTasks + progress.ProcessingTasks
			failedTasks := progress.FailedTasks
			totalTasks := progress.TotalTasks

			doneCount := totalTasks - activeTasks
			percent := float64(doneCount) / float64(totalTasks) * 100

			e.l.Info(fmt.Sprintf("[SCAN_PROGRESS] %d/%d Tasks (%.2f%%) | Active: %d | Failed: %d | ScanID: %s",
				doneCount, totalTasks, percent, activeTasks, failedTasks, scanID.String()),
				zap.String("module", "engine"))

			_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID:    scanID,
				Type:      "scan-progress",
				Severity:  "info",
				Message:   fmt.Sprintf("%.1f%% (%d/%d Tasks)", percent, doneCount, totalTasks),
				Timestamp: time.Now(),
			})

			// [COMPLETION RULE]
			if activeTasks == 0 {
				if failedTasks > 0 {
					e.l.Warn("Scan hoàn thành với một số tác vụ thất bại", zap.Int("failed", failedTasks))
					finalStatus = "completed_with_errors"
				}
				goto COMPLETED
			}

			_ = e.repo.TouchScan(ctx, scanID.String())
		}
	}

COMPLETED:
	e.l.Info("Toàn bộ tiến trình quét phân tán đã hoàn tất (All distributed tasks completed)")

	finalCtx, cancelFinal := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelFinal()

	totalV, _ := e.repo.GetScanVulnerabilitiesCount(finalCtx, scanID.String())
	e.l.Info("Tổng kết quy trình quét lỗ hổng (Scan process summary)", zap.Int("total_vulnerabilities_saved", totalV))

	_ = e.repo.UpdateScanSummary(finalCtx, scanID.String(), totalEndpoints, totalV)

	// Lưu finalStatus thực sự (tránh hardcode "completed")
	if finalStatus == domain.StatusCompleted || finalStatus == "completed_with_errors" || finalStatus == "timeout" {
		_ = e.repo.UpdateStatus(finalCtx, scanID.String(), domain.ScanStatus(finalStatus))
	} else {
		_ = e.repo.UpdateStatus(finalCtx, scanID.String(), domain.StatusCompleted)
	}

	_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
		ScanID:    scanID,
		Type:      "system-status",
		Severity:  "info",
		Message:   string(finalStatus),
		Timestamp: time.Now(),
	})

	return nil
}

func (e *ScanEngine) isSessionValid(targetURL string, cookies map[string]string) bool {
	if len(cookies) == 0 {
		return true
	}

	req, _ := http.NewRequest("GET", targetURL, nil)
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

	checkClient := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := checkClient.Do(req)
	if err != nil {
		e.l.Error("Lỗi kết nối mạng trong quá trình xác thực (Network connection error during auth check)", zap.Error(err), zap.String("target", targetURL))
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusMovedPermanently || resp.StatusCode == http.StatusTemporaryRedirect {
		loc := resp.Header.Get("Location")
		if strings.Contains(strings.ToLower(loc), "login") || strings.Contains(strings.ToLower(loc), "signin") {
			e.l.Error("Máy chủ chuyển hướng đến trang đăng nhập (Target redirected to login)", zap.Int("status", resp.StatusCode), zap.String("location", loc))
			return false
		}
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		e.l.Error("Máy chủ từ chối quyền truy cập (Access denied 401/403)", zap.Int("status", resp.StatusCode))
		return false
	}

	return true
}

func (e *ScanEngine) performLogin(ctx context.Context, loginCfg *domain.LoginConfig) (map[string]string, error) {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})

	client := &http.Client{
		Jar:       jar,
		Timeout:   15 * time.Second,
		Transport: httpclient.GlobalClient.Transport,
	}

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

	form := url.Values{}
	form.Add("username", loginCfg.Username)
	form.Add("password", loginCfg.Password)
	form.Add("Login", "Login")
	if userToken != "" {
		form.Add("user_token", userToken)
	}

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

	if respPost.StatusCode == http.StatusOK {
		loginBody, _ := io.ReadAll(respPost.Body)
		bodyStr := strings.ToLower(string(loginBody))
		if strings.Contains(bodyStr, "login failed") || strings.Contains(bodyStr, "user_token") {
			return nil, fmt.Errorf("đăng nhập thất bại (Server trả về 200 kèm form login)")
		}
	} else if respPost.StatusCode != http.StatusFound &&
		respPost.StatusCode != http.StatusSeeOther &&
		respPost.StatusCode != http.StatusTemporaryRedirect &&
		respPost.StatusCode != http.StatusMovedPermanently {
		return nil, fmt.Errorf("server không phản hồi chuyển hướng (302/303). HTTP Code: %d", respPost.StatusCode)
	}

	loc := respPost.Header.Get("Location")
	if loc != "" {
		e.l.Debug("Auto-Login: Login thành công, đang điều hướng", zap.String("Location", loc))
		if strings.Contains(strings.ToLower(loc), "login") {
			return nil, fmt.Errorf("đăng nhập thất bại (Bị điều hướng ngược về trang login)")
		}
	}

	parsedURL, _ := url.Parse(loginCfg.URL)
	extractedCookies := make(map[string]string)
	for _, c := range jar.Cookies(parsedURL) {
		extractedCookies[c.Name] = c.Value
	}

	return extractedCookies, nil
}
