package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/internal/worker/pool"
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
	"golang.org/x/time/rate"
)

type ScanConfig struct {
	Cookies      map[string]string `json:"cookies"`
	ExcludePaths []string          `json:"exclude_paths"`
	RPS          int               `json:"rps"`
	ScanType     string            `json:"scan_type"`
	IgnoreRobots bool              `json:"ignore_robots"`
	SafeMode     bool              `json:"safe_mode"`
	Login        *LoginConfig      `json:"login,omitempty"`
}
type LoginConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}
type ScanEngine struct {
	repo     repository.ScanRepository
	producer kafka.Producer
}

func NewScanEngine(repo repository.ScanRepository, producer kafka.Producer) *ScanEngine {
	return &ScanEngine{repo: repo, producer: producer}
}

func (e *ScanEngine) Run(ctx context.Context, scanID uuid.UUID, targetURL string, configStr string) error {
	logger.Log.Info("Engine: Bắt đầu xử lý Scan", zap.String("scan_id", scanID.String()))
	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusInProgress)

	var scanCfg ScanConfig
	if configStr != "" && configStr != "{}" {
		if err := json.Unmarshal([]byte(configStr), &scanCfg); err != nil {
			logger.Log.Warn("Engine: Lỗi parse Scan Config, bỏ qua config", zap.Error(err))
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
		logger.Log.Info("Engine: Kích hoạt Auto-Login tự động...", zap.String("login_url", scanCfg.Login.URL))
		newCookies, err := e.performLogin(ctx, scanCfg.Login)

		if err != nil {
			logger.Log.Error("Engine: Auto-Login thất bại, Hủy phiên quét!", zap.Error(err))
			_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
			return err
		}

		logger.Log.Info("Engine: Authentication successful. New session context captured.")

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
		logger.Log.Error("Engine: Lỗi thu thập dữ liệu mục tiêu", zap.Error(err))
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
		sqliRule = &scanner.ScanRule{}
	}

	xssRule, err := scanner.LoadRuleFromFile("rules/xss.json")
	if err != nil {
		xssRule = &scanner.ScanRule{}
	}

	headerRule, err := scanner.LoadHeaderRuleFromFile("rules/headers.json")
	if err != nil {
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

	// Tạo kênh nhận kết quả cục bộ cho riêng phiên quét này
	resultCh := make(chan pool.Result, totalPending)

	go func() {
		// Ném toàn bộ bề mặt tấn công vào Global Pool
		for _, ep := range pendingEndpoints {
			pool.GlobalPool.AddJob(pool.Job{
				ScanID:       scanID,
				Endpoint:     ep,
				Cookies:      scanCfg.Cookies,
				SqliRule:     sqliRule,
				XssRule:      xssRule,
				HeaderRule:   headerRule,
				SqliTimeRule: sqliTimeRule,
				InfoRule:     infoRule,
				ResultCh:     resultCh,
				Ctx:          ctx,
				Limiter:      limiter,
			})
		}
	}()

	var totalVulns int
	// Đứng chờ Worker trong Global Pool làm xong và báo về (Chờ đúng tổng số Endpoint)
	for i := 0; i < totalPending; i++ {
		result := <-resultCh
		for _, v := range result.Vulnerabilities {
			vulnToSave := v
			logger.Log.Info("Engine: Fuzzer phát hiện lỗ hổng",
				zap.String("type", vulnToSave.Type),
				zap.String("severity", vulnToSave.Severity),
				zap.String("url", vulnToSave.URL),
				zap.String("param", vulnToSave.Parameter),
				zap.String("payload", vulnToSave.Payload), // Bật lên nếu muốn soi payload
			)
			err := e.repo.CreateVulnerability(ctx, &vulnToSave)
			if err != nil {
				// Ép kiểu lỗi về pq.Error và check mã 23505 (Unique Violation)
				if pqErr, ok := err.(*pq.Error); ok && pqErr.Code == "23505" {
					logger.Log.Debug("Engine: Bỏ qua lưu lỗi trùng lặp (Đã tồn tại trong DB)",
						zap.String("type", vulnToSave.Type),
						zap.String("url", vulnToSave.URL),
						zap.String("param", vulnToSave.Parameter),
					)
				} else {
					logger.Log.Error("Engine: Lỗi System khi lưu Database", zap.Error(err), zap.String("scan_id", scanID.String()))
				}
			} else {
				totalVulns++

				// Gộp logic metrics, chỉ gọi 1 lần ở bên ngoài để đếm mọi lỗi
				metrics.TotalVulnerabilitiesFound.WithLabelValues(vulnToSave.Severity, vulnToSave.Type).Inc()
				logger.Log.Info("Engine: Lưu DB thành công", zap.String("vuln_id", vulnToSave.ID.String()), zap.String("type", vulnToSave.Type))
				// Ép về chữ thường để so sánh an toàn tuyệt đối
				sevLower := strings.ToLower(vulnToSave.Severity)

				if sevLower == "high" || sevLower == "critical" || sevLower == "medium" || sevLower == "low" || sevLower == "info" {
					//	if vulnToSave.Severity == "High" || vulnToSave.Severity == "Critical" || vulnToSave.Severity == "Medium" {
					vulnEvent := domain.VulnerabilityEvent{
						ScanID:    scanID,
						Type:      vulnToSave.Type,
						Severity:  vulnToSave.Severity,
						URL:       vulnToSave.URL,
						Parameter: vulnToSave.Parameter,
						Payload:   vulnToSave.Payload,
						Message:   "CẢNH BÁO: Phát hiện " + vulnToSave.Type + " tại tham số [" + vulnToSave.Parameter + "]",
						Timestamp: time.Now(),
					}
					_ = e.producer.PublishMessage("vuln-events", vulnEvent)
				}
			}
		}
		myredis.Client.SAdd(ctx, checkpointKey, result.Endpoint.GenerateHash())
		myredis.Client.Expire(ctx, checkpointKey, 7*24*time.Hour) // Dọn rác Redis sau 7 ngày
	}
	close(resultCh) // Giải phóng kênh sau khi nhận đủ hàng

	logger.Log.Info("Engine: Hoàn thành quét lỗ hổng", zap.Int("total_vulnerabilities_saved", totalVulns))

	_ = e.repo.UpdateScanSummary(ctx, scanID.String(), totalEndpoints, totalVulns)
	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusCompleted)

	myredis.Client.Del(ctx, checkpointKey)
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
	client := httpclient.GlobalClient // Tận dụng Client tối ưu
	extractedCookies := make(map[string]string)

	// TRUY CẬP TRANG ĐỂ LẤY TOKEN CSRF
	reqGet, _ := http.NewRequestWithContext(ctx, "GET", loginCfg.URL, nil)
	respGet, err := client.Do(reqGet)
	if err != nil {
		return nil, fmt.Errorf("lỗi truy cập trang login: %v", err)
	}
	defer respGet.Body.Close()

	// Lưu cookie PHPSESSID được cấp ở lần chạm mặt đầu tiên
	for _, cookie := range respGet.Cookies() {
		extractedCookies[cookie.Name] = cookie.Value
	}

	bodyBytes, _ := io.ReadAll(respGet.Body)
	bodyString := string(bodyBytes)

	// ENTERPRISE: Dùng Regex bao chuẩn để bắt CSRF Token (Chấp cả nháy đơn/nháy kép)
	userToken := ""
	re := regexp.MustCompile(`name=['"]user_token['"]\s*value=['"]([^'"]+)['"]`)
	matches := re.FindStringSubmatch(bodyString)
	if len(matches) > 1 {
		userToken = matches[1]
		logger.Log.Debug("Auto-Login: Bóc tách thành công CSRF Token", zap.String("token", userToken))
	} else {
		logger.Log.Warn("Auto-Login: Không tìm thấy CSRF Token trong mã HTML!")
	}

	// --- PHA 2: BẮN FORM ĐĂNG NHẬP ---
	form := url.Values{}
	form.Add("username", loginCfg.Username)
	form.Add("password", loginCfg.Password)
	form.Add("Login", "Login") // Phải có trường này DVWA mới chịu
	if userToken != "" {
		form.Add("user_token", userToken)
	}

	reqPost, _ := http.NewRequestWithContext(ctx, "POST", loginCfg.URL, strings.NewReader(form.Encode()))
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	// Gắn cookie PHPSESSID vừa lấy được ở Pha 1 vào lệnh POST này
	for k, v := range extractedCookies {
		reqPost.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	respPost, err := client.Do(reqPost)
	if err != nil {
		return nil, fmt.Errorf("lỗi POST đăng nhập: %v", err)
	}
	defer respPost.Body.Close()

	// Cập nhật lại Cookie nếu Server cấp Cookie mới
	for _, cookie := range respPost.Cookies() {
		extractedCookies[cookie.Name] = cookie.Value
	}

	if respPost.StatusCode != http.StatusFound && respPost.StatusCode != http.StatusTemporaryRedirect {
		return nil, fmt.Errorf("server không phản hồi 302. HTTP Code: %d", respPost.StatusCode)
	}

	loc := respPost.Header.Get("Location")
	logger.Log.Debug("Auto-Login: Đang bị điều hướng...", zap.String("Location", loc))

	if strings.Contains(strings.ToLower(loc), "login") {
		return nil, fmt.Errorf("đăng nhập thất bại (Bị đuổi về trang login). Khả năng cao do sai Pass hoặc DVWA chưa Create Database")
	}

	return extractedCookies, nil
}
