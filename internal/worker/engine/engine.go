package engine

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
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
	"golang.org/x/net/html"
	"golang.org/x/net/publicsuffix"
)

var (
	loginActionRegex = regexp.MustCompile(`(?i)<form[^>]*action=['"][^'"]*(login|signin|authenticate)`)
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

	l := e.l.With(
		zap.String("trace_id", uuid.New().String()),
		zap.String("scan_id", scanID.String()),
		zap.String("target", targetURL),
	)

	l.Info("Bắt đầu xử lý phiên quét")

	_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusInProgress)

	l.Info("Đang thu thập endpoints bằng crawler...")

	sessionAlreadyValidated := false

	validationURL := targetURL
	if scanCfg.ProtectedURL != "" {
		validationURL = scanCfg.ProtectedURL

		// [SECURITY]: Chống tấn công rò rỉ Cookie (Cookie Leakage) qua ProtectedURL khác Domain
		targetParsed, errT := url.Parse(targetURL)
		protectedParsed, errP := url.Parse(validationURL)
		if errT == nil && errP == nil {
			targetTLD, err1 := publicsuffix.EffectiveTLDPlusOne(targetParsed.Hostname())
			protectedTLD, err2 := publicsuffix.EffectiveTLDPlusOne(protectedParsed.Hostname())
			if err1 != nil || err2 != nil || targetTLD != protectedTLD {
				e.l.Error("ProtectedURL khác Domain (TLD+1) với TargetURL, từ chối quét để tránh gửi Cookie ra ngoài (Security Violation)", zap.String("target_tld", targetTLD), zap.String("protected_tld", protectedTLD))
				_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
				return fmt.Errorf("protected_url host mismatch")
			}
		}
	}

	if scanCfg.Login != nil && scanCfg.ScanType != "api" {
		// Serialize Cookies ban đầu để chống lỗi Multi-Tenant (Cross-Scan)
		cookieStr := ""
		if len(scanCfg.Cookies) > 0 {
			var keys []string
			for k := range scanCfg.Cookies {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				cookieStr += fmt.Sprintf("%s=%s;", k, scanCfg.Cookies[k])
			}
		}

		// Serialize Headers ban đầu để phân biệt Tenant rõ ràng hơn (Canonicalize keys)
		headerStr := ""
		if len(scanCfg.Headers) > 0 {
			headerMap := make(map[string]string)
			for k, v := range scanCfg.Headers {
				lowKey := strings.ToLower(k)
				if _, exists := headerMap[lowKey]; exists {
					e.l.Warn("Cảnh báo: Header bị trùng lặp sau khi Canonicalize (Duplicate Canonical Header)", zap.String("header", k))
				}
				headerMap[lowKey] = v
			}
			var hKeys []string
			for k := range headerMap {
				hKeys = append(hKeys, k)
			}
			sort.Strings(hKeys)
			for _, k := range hKeys {
				headerStr += fmt.Sprintf("%s=%v;", k, headerMap[k])
			}
		}

		// Bảo mật bộ nhớ: Fingerprint Credential dùng HMAC để chống Rainbow Table/Brute Force khi Dump Heap
		// Lấy Secret từ Cấu hình (Bắt buộc) để tránh Hardcode trong Source Code
		secretKey := e.cfg.SessionHMACKey
		mac := hmac.New(sha256.New, []byte(secretKey))
		mac.Write([]byte(scanCfg.Login.Username + ":" + scanCfg.Login.Password))
		credentialFingerprint := hex.EncodeToString(mac.Sum(nil))

		// [CROSS-SCAN ANTI-STAMPEDE]: Dùng SHA256 để định danh phiên quét có cùng Target, Credentials, Initial Cookies và Headers
		hashString := fmt.Sprintf("%s|%s|%s|%s|%s", validationURL, scanCfg.Login.URL, credentialFingerprint, cookieStr, headerStr)
		hashBytes := sha256.Sum256([]byte(hashString))
		loginHash := hex.EncodeToString(hashBytes[:])

		// Tăng version (v2) để tương thích ngược khi thay đổi cấu trúc Cache (vd: lên SerializableCookie)
		sessionKey := fmt.Sprintf("session_cache:v2:%s", loginHash)

		type CachedSessionData struct {
			Cookies     map[string]string `json:"cookies"`
			ValidatedAt time.Time         `json:"validated_at"`
		}

		var finalCookies map[string]string

		// [GLOBAL ANTI-STAMPEDE]: Bao phủ toàn bộ quá trình Validate và Login
		deadline := time.Now().Add(3 * time.Minute)
		for time.Now().Before(deadline) {
			redisCtx, cancelRedis := context.WithTimeout(ctx, 3*time.Second)
			cachedSession, err := myredis.Client.Get(redisCtx, sessionKey).Result()
			cancelRedis()
			if err == nil && cachedSession != "" {
				var sessionData CachedSessionData
				if err := json.Unmarshal([]byte(cachedSession), &sessionData); err == nil {
					// Nếu session còn tươi (validate trong 1 phút), Leader hoặc Follower đều xài ngay
					if time.Since(sessionData.ValidatedAt) < 5*time.Minute {
						l.Info("Chế độ phục hồi: Session cũ vừa được validate gần đây, tái sử dụng (Skipping Network Validation)", zap.String("session_hash", loginHash))
						finalCookies = sessionData.Cookies
						sessionAlreadyValidated = true
						break
					}
				}
			}

			lockKey := fmt.Sprintf("lock:session_validate:%s", loginHash)
			lockValue := uuid.New().String()
			lockCtx, cancelLock := context.WithTimeout(context.Background(), 3*time.Second)
			locked, _ := myredis.Client.SetNX(lockCtx, lockKey, lockValue, 2*time.Minute).Result() // Tăng TTL lên 2 phút chống timeout khi Login chậm
			cancelLock()

			if locked {
				// Dùng Closure để đảm bảo defer chạy ngay khi kết thúc Validate/Login chứ không giữ Lock suốt thời gian Scan
				success, errLoop := func() (bool, error) {
					// Đảm bảo giải phóng Lock bằng Lua Script để chống xóa nhầm (Classic Distributed Lock Bug)
					defer func() {
						script := `
							if redis.call("GET", KEYS[1]) == ARGV[1] then
								return redis.call("DEL", KEYS[1])
							else
								return 0
							end
						`
						unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer cancel()
						if _, errEval := myredis.Client.Eval(unlockCtx, script, []string{lockKey}, lockValue).Result(); errEval != nil {
							l.Warn("Lỗi khi giải phóng Distributed Lock", zap.Error(errEval))
						}
					}()

					// Double-check lần nữa phòng khi Leader trước vừa giải phóng Lock
					redisCtx, cancelRedis := context.WithTimeout(ctx, 3*time.Second)
					cachedSession, err = myredis.Client.Get(redisCtx, sessionKey).Result()
					cancelRedis()
					needLogin := true
					var currentCookies map[string]string

					if err == nil && cachedSession != "" {
						var sessionData CachedSessionData
						if err := json.Unmarshal([]byte(cachedSession), &sessionData); err == nil {
							if time.Since(sessionData.ValidatedAt) < 5*time.Minute {
								finalCookies = sessionData.Cookies
								sessionAlreadyValidated = true
								return true, nil // Thoát luôn, defer tự nhả lock
							}
							// Nếu > 1 phút, Leader ping mạng
							if e.isSessionValid(validationURL, sessionData.Cookies, scanCfg.Headers) {
								l.Info("Chế độ phục hồi: Session cũ còn hiệu lực, cập nhật lại ValidatedAt", zap.String("session_hash", loginHash))
								currentCookies = sessionData.Cookies
								needLogin = false
							} else {
								l.Warn("Session trong Redis đã hết hạn, tiến hành đăng nhập lại", zap.String("session_hash", loginHash))
							}
						}
					}

					if needLogin {
						l.Info("Khởi chạy module đăng nhập tự động (Auto-login module activated)", zap.String("login_url", scanCfg.Login.URL))
						// Đặt timeout cứng 1 phút cho Login để đảm bảo không vượt quá TTL của Lock
						loginCtx, cancelLogin := context.WithTimeout(ctx, 1*time.Minute)
						newCookies, errLogin := e.performLogin(loginCtx, scanCfg.Login, scanCfg.Headers, validationURL)
						cancelLogin()

						if errLogin != nil {
							l.Error("Đăng nhập tự động thất bại, hủy phiên quét (Auto-login failed, scan aborted)", zap.Error(errLogin))
							_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
							return false, errLogin
						}

						l.Info("Xác thực thành công, đã thu thập phiên đăng nhập mới (Authentication successful, session captured)")

						currentCookies = scanCfg.Cookies
						if currentCookies == nil {
							currentCookies = make(map[string]string)
						}
						// Chỉ gộp Cookie mới từ phiên đăng nhập nếu User chưa thiết lập thủ công
						for k, v := range newCookies {
							if _, exists := currentCookies[k]; !exists {
								currentCookies[k] = v
							}
						}
					}

					// Lưu Session vào Redis với Timestamp để chia sẻ trạng thái
					sessionData := CachedSessionData{
						Cookies:     currentCookies,
						ValidatedAt: time.Now(),
					}
					sessionBytes, marshalErr := json.Marshal(sessionData)
					if marshalErr != nil {
						l.Warn("Lỗi không thể Serialize Session để lưu vào Redis", zap.Error(marshalErr))
					} else {
						cacheCtx, cancelCache := context.WithTimeout(context.Background(), 3*time.Second)
						errSet := myredis.Client.Set(cacheCtx, sessionKey, sessionBytes, 30*time.Minute).Err()
						cancelCache()
						if errSet != nil {
							l.Error("Lỗi ghi Session vào Redis, các phiên quét khác (Follower) có thể sẽ phải đăng nhập lại", zap.Error(errSet))
							// Vẫn tiếp tục chạy cho Leader, nhưng Follower có thể dính race condition
						}
					}

					// Clone map để tránh Race Condition khi scanCfg.Cookies bị mutate bởi module khác
					finalCookies = maps.Clone(currentCookies)
					sessionAlreadyValidated = true
					return true, nil
				}()

				if errLoop != nil {
					return errLoop
				}
				if success {
					break // Hoàn thành phần của Leader
				}
			} else {
				// Follower ngủ chờ Leader
				l.Info("Đang chờ Leader Worker xử lý Session (Anti-stampede)", zap.String("scan_id", scanID.String()))
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(500 * time.Millisecond):
				}
			}
		}

		if finalCookies != nil {
			if scanCfg.Cookies == nil {
				scanCfg.Cookies = make(map[string]string)
			}
			for k, v := range finalCookies {
				scanCfg.Cookies[k] = v
			}
		} else {
			e.l.Error("Quá thời gian chờ Worker khác xử lý Session (Timeout waiting for lock)")
			_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
			return fmt.Errorf("timeout waiting for session lock")
		}
	}

	if scanCfg.ScanType != "api" && !sessionAlreadyValidated {
		if len(scanCfg.Cookies) > 0 {
			if !e.isSessionValid(validationURL, scanCfg.Cookies, scanCfg.Headers) {
				e.l.Error("Lỗi kết nối mạng hoặc xác thực thất bại đối với mục tiêu (Target unreachable or auth failed)", zap.String("target", validationURL))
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

	// CRAWLER GỌI NHƯ CŨ
	if cachedEndpoints == "" {
		if scanCfg.ScanType == "api" {
			endpoints, err = swagger.ParseOpenAPI(ctx, targetURL, scanID.String())
		} else {
			// Giải nén con trỏ an toàn (Safe Dereferencing)
			depth := 3
			if scanCfg.MaxDepth != nil && *scanCfg.MaxDepth > 0 {
				depth = *scanCfg.MaxDepth
			}

			ignoreRob := true // Mặc định Offensive Tooling luôn bỏ qua robots
			if scanCfg.IgnoreRobots != nil {
				ignoreRob = *scanCfg.IgnoreRobots
			}

			endpoints, err = crawler.RunCrawler(
				targetURL, depth, scanID.String(), scanCfg.Cookies,
				scanCfg.ExcludePaths, ignoreRob,
				scanCfg.MaxEndpoints, scanCfg.MaxURLs, scanCfg.MaxSamePathVariants,
			)
		}

		// ===============================================================
		// [CLEAN CODE]: Sử dụng errors.Is thay vì strings.Contains
		// ===============================================================
		if err != nil {
			if errors.Is(err, crawler.ErrRobotsBlocked) {
				e.l.Warn("Robots.txt chặn quét, hệ thống tự động bypass để quét tiếp", zap.Error(err))
				err = nil // Dập lỗi để hệ thống tiếp tục
			} else {
				e.l.Error("Lỗi Crawler nghiêm trọng (Network/Timeout)", zap.Error(err))
				_ = e.repo.UpdateStatus(ctx, scanID.String(), domain.StatusFailed)
				return err
			}
		} else if len(endpoints) > 0 {
			data, _ := json.Marshal(endpoints)
			cacheCtx, cancelCache := context.WithTimeout(context.Background(), 3*time.Second)
			myredis.Client.Set(cacheCtx, endpointCacheKey, data, 12*time.Hour)
			cancelCache()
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
		// Dùng biến tạm an toàn
		isSafeMode := false
		if scanCfg.SafeMode != nil {
			isSafeMode = *scanCfg.SafeMode
		}

		if isSafeMode && ep.IsMutating {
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
		maxP = 5 // Giá trị mặc định an toàn
		if scanCfg.FastPayloadCount != nil && *scanCfg.FastPayloadCount > 0 {
			maxP = *scanCfg.FastPayloadCount // Chỉ gán nếu user thực sự có gửi
		}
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

		parentTaskID := uuid.New()
		epHash := ep.GenerateHash()
		parentTaskKey := domain.GenerateTaskKey(scanID.String(), epHash, "parent")

		// [SMART PARTITIONING]: Băm Key để load-balance nhưng vẫn giữ Host Locality tương đối
		targetURLParsed, _ := url.Parse(ep.URL)
		host := "unknown"
		if targetURLParsed != nil {
			host = targetURLParsed.Host
		}
		bucket := crc32.ChecksumIEEE([]byte(ep.URL)) % 4 // Tách làm 4 bucket
		kafkaKey := fmt.Sprintf("%s:%d", host, bucket)

		paramsJSON, _ := json.Marshal(ep.ParamData)
		paramsStr := string(paramsJSON)
		cookiesJSON, _ := json.Marshal(scanCfg.Cookies)
		cookiesStr := string(cookiesJSON)

		parentTask := &domain.ScanTask{
			ID:              parentTaskID,
			ScanID:          scanID,
			TaskKey:         parentTaskKey,
			URL:             ep.URL,
			Method:          ep.Method,
			Params:          paramsStr,
			Headers:         cookiesStr,
			EndpointHash:    epHash,
			WorkloadType:    "parent",
			Status:          "completed",
			Generation:      scan.Generation,
			RetryCount:      0,
			MaxRetries:      0,
			OriginalPayload: []byte("{}"),
			PayloadVersion:  "1",
			CreatedAt:       time.Now(),
			UpdatedAt:       time.Now(),
		}

		// Tạo Parent Task (Không đẩy Outbox)
		txCtx, cancelTx := context.WithTimeout(ctx, 5*time.Second)
		isNew, err := e.repo.CreateTaskAtomicWithDedupe(txCtx, parentTaskKey, parentTask, nil)
		cancelTx()

		if err != nil {
			e.l.Error("❌ Lỗi đăng ký Parent Task", zap.Error(err), zap.String("url", ep.URL))
			continue
		}
		if !isNew {
			e.l.Debug("Task đã được register trước đó (dedupe skip)", zap.String("url", ep.URL))
			continue
		}

		// Helper tạo Child Task
		createChild := func(workloadType domain.WorkloadType) {
			childTaskID := uuid.New()
			childTaskKey := domain.GenerateTaskKey(scanID.String(), epHash, string(workloadType))

			dedupeHeaders := true
			if scanCfg.DeduplicateHeaders != nil {
				dedupeHeaders = *scanCfg.DeduplicateHeaders
			}

			zoneDepth := 1
			if scanCfg.HeaderZoneDepth != nil {
				zoneDepth = *scanCfg.HeaderZoneDepth
			}

			diffThreshold := 0.05
			if scanCfg.DifferentialThreshold != nil {
				diffThreshold = *scanCfg.DifferentialThreshold
			}

			rps := 20
			if scanCfg.RPS != nil && *scanCfg.RPS > 0 {
				rps = *scanCfg.RPS
			}
			jobEvent := domain.EndpointJobEvent{
				TaskID:                childTaskID,
				ScanID:                scanID,
				Endpoint:              ep,
				WorkloadType:          workloadType,
				Cookies:               scanCfg.Cookies,
				FuzzStrategy:          strat,
				MaxPayloads:           maxP,
				DeduplicateHeaders:    dedupeHeaders, // Dùng biến an toàn
				HeaderZoneDepth:       zoneDepth,     // Dùng biến an toàn
				DifferentialThreshold: diffThreshold, // Dùng biến an toàn
				RPS:                   rps,           // Dùng biến an toàn
				Timestamp:             time.Now(),
				Generation:            scan.Generation,
			}

			payloadBytes, _ := json.Marshal(jobEvent)

			childTask := &domain.ScanTask{
				ID:              childTaskID,
				ScanID:          scanID,
				TaskKey:         childTaskKey,
				ParentTaskID:    &parentTaskID,
				URL:             ep.URL,
				Method:          ep.Method,
				Params:          paramsStr,
				Headers:         cookiesStr,
				EndpointHash:    epHash,
				WorkloadType:    string(workloadType),
				Status:          domain.TaskStatusPending,
				Generation:      scan.Generation,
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
				Key:     fmt.Sprintf("%s|%s", kafkaKey, childTaskKey), // Smart Partitioning + Idempotency Key
				Payload: payloadBytes,
			}

			txCtxChild, cancelTxChild := context.WithTimeout(ctx, 5*time.Second)
			_, err = e.repo.CreateTaskAtomicWithDedupe(txCtxChild, childTaskKey, childTask, outboxEvent)
			cancelTxChild()
			if err != nil {
				e.l.Error("❌ Lỗi đăng ký Child Task", zap.Error(err), zap.String("workload", string(workloadType)))
			}
		}

		// Fork thành các Child Tasks (Ngoại trừ Passive vì chúng ta chưa migrate nó vào đây, nhưng cứ thêm)
		// Thực tế hiện tại hệ thống chỉ test Active, nhưng cấu trúc chuẩn thì gồm:
		createChild(domain.PassiveWorkload)
		createChild(domain.ActiveFastWorkload)
		createChild(domain.ActiveSlowWorkload)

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
					ScanID: scanID, Category: "SYSTEM-STATUS", Severity: "info", Message: statusMsg, Timestamp: time.Now(),
				})
				return context.Canceled
			}
			e.l.Error("Phiên quét vượt quá thời gian tối đa (Scan timeout exceeded)", zap.String("scan_id", scanID.String()))
			_ = e.producer.PublishMessage("vuln-events", domain.VulnerabilityEvent{
				ScanID: scanID, Category: "SYSTEM-STATUS", Severity: "error", Message: "TIMEOUT", Timestamp: time.Now(),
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
				Category:  "SCAN-PROGRESS",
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
		Category:  "SYSTEM-STATUS",
		Severity:  "info",
		Message:   string(finalStatus),
		Timestamp: time.Now(),
	})

	return nil
}

func containsAuthFailure(v any) bool {
	switch val := v.(type) {
	case map[string]any:
		for k, child := range val {
			kLower := strings.ToLower(k)
			if kLower == "error" || kLower == "unauthorized" || kLower == "forbidden" {
				if str, ok := child.(string); ok && str != "" {
					return true
				}
				if b, ok := child.(bool); ok && b {
					return true
				}
			}
			if kLower == "authenticated" || kLower == "authorized" || kLower == "logged_in" {
				if b, ok := child.(bool); ok && !b {
					return true
				}
			}
			if kLower == "success" {
				if b, ok := child.(bool); ok && !b {
					return true
				}
			}
			if kLower == "status" {
				if str, ok := child.(string); ok && (strings.Contains(strings.ToLower(str), "unauthorized") || strings.Contains(strings.ToLower(str), "forbidden") || strings.Contains(strings.ToLower(str), "error")) {
					return true
				}
			}
			if kLower == "message" || kLower == "detail" || kLower == "reason" {
				if str, ok := child.(string); ok && (strings.Contains(strings.ToLower(str), "unauthorized") || strings.Contains(strings.ToLower(str), "forbidden") || strings.Contains(strings.ToLower(str), "authentication required") || strings.Contains(strings.ToLower(str), "expired")) {
					return true
				}
			}
			if containsAuthFailure(child) {
				return true
			}
		}
	case []any:
		for _, child := range val {
			if containsAuthFailure(child) {
				return true
			}
		}
	}
	return false
}

func (e *ScanEngine) isSessionValid(targetURL string, cookies map[string]string, headers map[string]string) bool {
	if len(cookies) == 0 && len(headers) == 0 {
		return true
	}

	req, _ := http.NewRequest("GET", targetURL, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	// Sử dụng Transport của GlobalClient (Kế thừa cấu hình AllowInvalidTLS từ Config) thay vì Hardcode
	baseTransport, ok := httpclient.GlobalClient.Transport.(*http.Transport)
	if !ok {
		e.l.Error("không thể thiết lập Transport: kiểu Transport không hỗ trợ (*http.Transport expected)")
		return false
	}
	transport := baseTransport.Clone()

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

	limitedReader := io.LimitReader(resp.Body, 64*1024)
	bodyBytes, _ := io.ReadAll(limitedReader)
	bodyStr := strings.ToLower(string(bodyBytes))

	if resp.StatusCode == http.StatusOK {
		// Nhận diện form login giả danh 200 OK (phổ biến ở WordPress, Jira, Keycloak)
		// Tránh False Positive ở các trang "Change Password" hoặc "Login History" bằng cách tìm Form chứa cụ thể Username, Password và Action
		hasForm := strings.Contains(bodyStr, "<form")
		hasPasswordInput := strings.Contains(bodyStr, `type="password"`) || strings.Contains(bodyStr, `type='password'`) || strings.Contains(bodyStr, `id="password"`)
		hasUsernameInput := strings.Contains(bodyStr, `name="username"`) || strings.Contains(bodyStr, `name="user"`) || strings.Contains(bodyStr, `name="login"`) || strings.Contains(bodyStr, `id="username"`) || strings.Contains(bodyStr, `type="email"`) || strings.Contains(bodyStr, `name="identifier"`) || strings.Contains(bodyStr, `name="account"`) || strings.Contains(bodyStr, `name="userid"`)

		hasActionLogin := loginActionRegex.MatchString(bodyStr)

		if hasForm && hasPasswordInput && hasUsernameInput && hasActionLogin {
			e.l.Error("Máy chủ trả về 200 OK nhưng chứa Form Đăng nhập (Session expired)", zap.Int("status", resp.StatusCode))
			return false
		}

		// Phát hiện API Auth (JWT) trả về 200 OK nhưng chứa thông báo lỗi (Recursive Deep Parse)
		if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
			var payload map[string]any
			if err := json.Unmarshal(bodyBytes, &payload); err == nil {
				if containsAuthFailure(payload) {
					e.l.Error("API trả về JSON 200 OK nhưng chứa thông báo lỗi xác thực (Deep JSON Inspection)", zap.Int("status", resp.StatusCode))
					return false
				}
			}
		}
	}

	if resp.StatusCode == http.StatusFound ||
		resp.StatusCode == http.StatusMovedPermanently ||
		resp.StatusCode == http.StatusTemporaryRedirect ||
		resp.StatusCode == http.StatusSeeOther {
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

func (e *ScanEngine) performLogin(ctx context.Context, loginCfg *domain.LoginConfig, headers map[string]string, targetURL string) (map[string]string, error) {
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})

	// Khởi tạo Login Timeout từ Config (tránh hardcode)
	loginTimeout := 15 * time.Second
	if e.cfg.LoginTimeout != "" {
		if d, err := time.ParseDuration(e.cfg.LoginTimeout); err == nil {
			loginTimeout = d
		}
	}

	client := &http.Client{
		Jar:       jar,
		Timeout:   loginTimeout,
		Transport: httpclient.GlobalClient.Transport,
	}

	reqGet, _ := http.NewRequestWithContext(ctx, "GET", loginCfg.URL, nil)
	for k, v := range headers {
		reqGet.Header.Set(k, v)
	}
	respGet, err := client.Do(reqGet)
	if err != nil {
		return nil, fmt.Errorf("lỗi truy cập trang login: %v", err)
	}
	defer respGet.Body.Close()

	limitedReader := io.LimitReader(respGet.Body, 64*1024)
	bodyBytes, _ := io.ReadAll(limitedReader)
	bodyString := string(bodyBytes)

	// Generic CSRF parsing: Dùng golang.org/x/net/html parse DOM Tree chống lỗi Regex HTML
	hiddenInputs := make(map[string]string)
	doc, errHTML := html.Parse(strings.NewReader(bodyString))
	if errHTML == nil {
		var f func(*html.Node)
		f = func(n *html.Node) {
			if n.Type == html.ElementNode && n.Data == "input" {
				var isHidden bool
				var name, value string
				for _, a := range n.Attr {
					if a.Key == "type" && strings.ToLower(a.Val) == "hidden" {
						isHidden = true
					}
					if a.Key == "hidden" {
						isHidden = true
					}
					if a.Key == "name" {
						name = a.Val
					}
					if a.Key == "value" {
						value = a.Val
					}
				}
				if isHidden && name != "" && value != "" {
					hiddenInputs[name] = value
					e.l.Debug("Auto-Login: Bóc tách thành công Hidden Field bằng DOM Parser", zap.String("name", name))
				}
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				f(c)
			}
		}
		f(doc)
	}

	form := url.Values{}

	userField := "username"
	if loginCfg.UsernameField != "" {
		userField = loginCfg.UsernameField
	}

	passField := "password"
	if loginCfg.PasswordField != "" {
		passField = loginCfg.PasswordField
	}

	form.Add(userField, loginCfg.Username)
	form.Add(passField, loginCfg.Password)
	form.Add("Login", "Login")

	// Add tất cả hidden fields vào form
	for k, v := range hiddenInputs {
		form.Add(k, v)
	}

	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	reqPost, _ := http.NewRequestWithContext(ctx, "POST", loginCfg.URL, strings.NewReader(form.Encode()))
	for k, v := range headers {
		reqPost.Header.Set(k, v)
	}
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	respPost, err := client.Do(reqPost)
	if err != nil {
		return nil, fmt.Errorf("lỗi POST đăng nhập: %v", err)
	}
	defer respPost.Body.Close()

	if respPost.StatusCode == http.StatusOK {
		limitedLoginReader := io.LimitReader(respPost.Body, 64*1024)
		loginBody, _ := io.ReadAll(limitedLoginReader)
		bodyStr := strings.ToLower(string(loginBody))

		// Đồng nhất Heuristic kiểm tra Form đăng nhập như isSessionValid để tránh False Positive với "Change Password"
		hasForm := strings.Contains(bodyStr, "<form")
		hasPasswordInput := strings.Contains(bodyStr, `type="password"`) || strings.Contains(bodyStr, `type='password'`) || strings.Contains(bodyStr, `id="password"`)
		hasUsernameInput := strings.Contains(bodyStr, `name="username"`) || strings.Contains(bodyStr, `name="user"`) || strings.Contains(bodyStr, `name="login"`) || strings.Contains(bodyStr, `id="username"`) || strings.Contains(bodyStr, `type="email"`) || strings.Contains(bodyStr, `name="identifier"`) || strings.Contains(bodyStr, `name="account"`) || strings.Contains(bodyStr, `name="userid"`)

		hasActionLogin := loginActionRegex.MatchString(bodyStr)

		if hasForm && hasPasswordInput && hasUsernameInput && hasActionLogin {
			return nil, fmt.Errorf("đăng nhập thất bại (Server trả về 200 kèm form đăng nhập lại)")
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

	// [SSO COOKIE FIX 10/10]: Follow redirect chain bằng cách GET validationURL (targetURL)
	parsedLoginURL, _ := url.Parse(loginCfg.URL)
	parsedTargetURL, _ := url.Parse(targetURL)
	redirectURLs := []*url.URL{parsedLoginURL, parsedTargetURL}

	if targetURL != "" && targetURL != loginCfg.URL {
		reqVerify, _ := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
		for k, v := range headers {
			reqVerify.Header.Set(k, v)
		}

		// Sử dụng CheckRedirect để thu thập tất cả các Domain trung gian (Okta, Auth0, Keycloak)
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			redirectURLs = append(redirectURLs, req.URL)
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		}

		respVerify, errV := client.Do(reqVerify)
		if errV == nil {
			respVerify.Body.Close()
		}
	}

	// Lấy Cookie từ tất cả các trang tham gia vào luồng SSO, nhưng lọc bỏ Domain bên thứ 3 (Okta, Microsoft)
	// Tránh Credential Collection Risk nếu Scanner này chạy diện rộng (Internet-wide)
	targetTLD, _ := publicsuffix.EffectiveTLDPlusOne(parsedTargetURL.Hostname())
	loginTLD, _ := publicsuffix.EffectiveTLDPlusOne(parsedLoginURL.Hostname())

	extractedCookies := make(map[string]string)
	for _, u := range redirectURLs {
		if u != nil {
			uTLD, _ := publicsuffix.EffectiveTLDPlusOne(u.Hostname())
			if uTLD == targetTLD || uTLD == loginTLD || targetTLD == "" {
				for _, c := range jar.Cookies(u) {
					extractedCookies[c.Name] = c.Value
				}
			} else {
				e.l.Debug("Auto-Login: Bỏ qua Cookie của Domain bên thứ ba (Security Filter)", zap.String("domain", u.Hostname()))
			}
		}
	}

	return extractedCookies, nil
}
