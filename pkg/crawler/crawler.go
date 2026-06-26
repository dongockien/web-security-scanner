package crawler

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/gocolly/colly"
	"github.com/gocolly/colly/extensions"
	"go.uber.org/zap"
)

// Khai báo lỗi chuẩn hóa cho toàn hệ thống
var ErrRobotsBlocked = errors.New("access blocked by robots.txt policy")

func normalizeURL(u string) string {
	parsed, err := url.Parse(u)
	if err != nil {
		return u
	}
	// KHÔNG XÓA trailing slash vì nó làm thay đổi đường dẫn (gây ra 301 Redirect)
	// KHÔNG XÓA Query ở đây vì nó làm thay đổi bản chất của Endpoint!
	parsed.Fragment = ""
	return parsed.String()
}

// RunCrawler cào toàn bộ URL và bóc tách các tham số (Endpoint) có khả năng bị tấn công
func RunCrawler(targetURL string, maxDepth int, scanID string, cookies map[string]string, excludePaths []string, ignoreRobots bool, maxEndpoints int, maxURLs int, maxSamePathVariants int) ([]domain.Endpoint, error) {
	var endpoints []domain.Endpoint
	var mu sync.Mutex

	var urlCount int32
	// const maxURLs = 1000
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	hostWithPort := parsedURL.Host
	hostWithoutPort := parsedURL.Hostname()

	// [FIX] Thêm biến thể www. vào danh sách domain được phép để không bị ngắt khi trang redirect
	allowedDomains := []string{hostWithPort, hostWithoutPort}
	if !strings.HasPrefix(hostWithoutPort, "www.") {
		allowedDomains = append(allowedDomains, "www."+hostWithoutPort)
	}

	c := colly.NewCollector(
		colly.MaxDepth(maxDepth),
		colly.Async(true),
		colly.AllowedDomains(allowedDomains...),
	)

	// Áp dụng công tắc VIP (Xóa bỏ dòng gán = false vô lý)
	c.IgnoreRobotsTxt = ignoreRobots

	extensions.RandomUserAgent(c)

	c.SetRequestTimeout(60 * time.Second)
	c.WithTransport(httpclient.GlobalClient.Transport)

	c.Limit(&colly.LimitRule{
		DomainGlob:  "*",
		Parallelism: 10,
		RandomDelay: 500 * time.Millisecond,
	})

	if len(excludePaths) > 0 {
		var regexps []*regexp.Regexp
		for _, p := range excludePaths {
			re, err := regexp.Compile(".*" + p + ".*")
			if err == nil {
				regexps = append(regexps, re)
			}
		}
		c.DisallowedURLFilters = regexps
	}

	c.OnError(func(r *colly.Response, err error) {
		logger.Log.Warn("Crawler gặp trở ngại", zap.String("url", r.Request.URL.String()), zap.Error(err))
	})

	allCookies := make(map[string]string)
	for k, v := range cookies {
		allCookies[k] = v
	}

	c.OnResponse(func(r *colly.Response) {
		logger.Log.Info("Crawler tải trang", zap.String("url", r.Request.URL.String()), zap.Int("status", r.StatusCode))

		// [ENTERPRISE FEATURE]: Thu thập Cookie từ Server để Fuzzer có thể tấn công sau này
		setCookies := r.Headers.Get("Set-Cookie")
		if setCookies != "" {
			parts := strings.Split(setCookies, ";")
			if len(parts) > 0 {
				kv := strings.SplitN(parts[0], "=", 2)
				if len(kv) == 2 {
					mu.Lock()
					allCookies[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
					mu.Unlock()
				}
			}
		}
	})

	// BỘ LỌC 1: Ngăn Colly tải lại cùng một URL và chặn vòng lặp vô tận
	c.OnRequest(func(r *colly.Request) {
		currentCount := atomic.AddInt32(&urlCount, 1)
		if maxURLs > 0 && currentCount > int32(maxURLs) {
			logger.Log.Warn("Crawler đã đạt giới hạn an toàn, tự động ngắt để chuyển sang Quét", zap.String("url", r.URL.String()))
			r.Abort()
			return
		}
		if len(cookies) > 0 {
			cookieStr := ""
			for k, v := range cookies {
				cookieStr += k + "=" + v + "; "
			}
			cookieStr = strings.TrimSuffix(cookieStr, "; ")
			r.Headers.Set("Cookie", cookieStr)
		}
		ctx := context.Background()
		link := r.URL.String()
		redisKey := fmt.Sprintf("scan:%s:visited_urls", scanID)

		added, err := myredis.Client.SAdd(ctx, redisKey, link).Result()
		if err == nil && added > 0 {
			myredis.Client.Expire(ctx, redisKey, 24*time.Hour)
		} else {
			r.Abort() // Đã cào rồi thì bỏ qua
		}
	})

	// Hàm Helper: Lưu Endpoint và dùng Redis để lọc các Endpoint trùng lặp cấu trúc
	addEndpoint := func(ep domain.Endpoint) {
		ep.URL = normalizeURL(ep.URL)
		ctx := context.Background()
		hash := ep.GenerateHash() // Băm cấu trúc URL + Method + Params
		redisKey := fmt.Sprintf("scan:%s:endpoints", scanID)

		// BỘ LỌC REDIS 2: Chỉ lưu Endpoint nếu cấu trúc hash này chưa từng xuất hiện
		added, err := myredis.Client.SAdd(ctx, redisKey, hash).Result()
		if err == nil && added > 0 {
			mu.Lock()
			// [ENTERPRISE]: Gán bản sao Cookies hiện tại cho Endpoint
			ep.Cookies = make(map[string]string)
			for k, v := range allCookies {
				ep.Cookies[k] = v
			}
			endpoints = append(endpoints, ep)
			mu.Unlock()
			myredis.Client.Expire(ctx, redisKey, 24*time.Hour)
			logger.Named("crawler").Debug("Phát hiện bề mặt tấn công mới", zap.String("url", ep.URL), zap.String("method", ep.Method), zap.Int("params_count", len(ep.Params)), zap.Int("cookies_count", len(ep.Cookies)))
		}
	}

	if parsedURL.RawQuery != "" {
		var seedParams []string
		seedParamData := make(map[string]string)
		for key, values := range parsedURL.Query() {
			seedParams = append(seedParams, key)
			if len(values) > 0 {
				seedParamData[key] = values[0]
			}
		}
		addEndpoint(domain.Endpoint{
			URL:           targetURL,
			Method:        "GET",
			Params:        seedParams,
			ParamData:     seedParamData,
			ContentType:   "",
			PayloadFormat: domain.FormatQuery,
			IsMutating:    false,
		})
	}

	// LOGIC MỚI 1: Bóc tách thẻ Form để lấy tham số POST/GET
	c.OnHTML("form", func(e *colly.HTMLElement) {
		action := e.Attr("action")
		method := strings.ToUpper(e.Attr("method"))
		if method == "" {
			method = "GET"
		}

		var absoluteURL string
		if action == "" || strings.HasPrefix(action, "#") {
			absoluteURL = e.Request.URL.String()
		} else {
			absoluteURL = e.Request.AbsoluteURL(action)
		}

		// KHÔNG xóa trailing slash - tránh gây 301 Redirect mất session khi scan
		if absoluteURL == "" {
			return
		}

		var params []string
		paramData := make(map[string]string)
		e.ForEach("input, textarea, select", func(_ int, el *colly.HTMLElement) {
			name := el.Attr("name")
			if name != "" {
				params = append(params, name)
				// Lấy giá trị mặc định (vd: value="admin", hoặc nội dung textarea)
				val := el.Attr("value")
				if el.Name == "textarea" {
					val = el.Text
				}
				paramData[name] = val
			}
		})

		payloadFormat := domain.FormatFormData
		contentType := "application/x-www-form-urlencoded"

		// Nếu Form là GET, dữ liệu phải được truyền qua URL (Query) chứ không phải Body
		if method == "GET" {
			payloadFormat = domain.FormatQuery
			contentType = ""
		}

		addEndpoint(domain.Endpoint{
			URL:           absoluteURL,
			Method:        method,
			Params:        params,
			ParamData:     paramData,
			ContentType:   contentType,
			PayloadFormat: payloadFormat,
			IsMutating:    method != "GET",
		})
	})

	// LOGIC 2: Phân tích link a[href] để lấy tham số Query String và đi tiếp
	c.OnHTML("a[href]", func(e *colly.HTMLElement) {
		link := e.Request.AbsoluteURL(e.Attr("href"))
		if link != "" {
			e.Request.Visit(link)

			u, err := url.Parse(link)
			// BẢN VÁ ENTERPRISE (IN-SCOPE CHECK):
			// Chỉ thêm Endpoint nếu link đó thuộc về tên miền mục tiêu (Domain của targetURL)
			if err == nil && u.RawQuery != "" && (u.Hostname() == hostWithoutPort || u.Host == hostWithPort) {
				var params []string
				for key := range u.Query() {
					params = append(params, key)
				}
				addEndpoint(domain.Endpoint{
					URL:           link,
					Method:        "GET",
					Params:        params,
					ContentType:   "",
					PayloadFormat: domain.FormatQuery,
					IsMutating:    false,
				})
			}
		}
	})
	logger.Log.Info("Crawler bắt đầu xâm nhập", zap.String("target", targetURL))

	err = c.Visit(targetURL)
	if err != nil {
		if strings.Contains(err.Error(), "blocked by robots.txt") {
			logger.Log.Warn("Crawler bị chặn bởi robots.txt của máy chủ!", zap.String("target", targetURL))
			logger.Log.Info("Mẹo: Hãy set 'ignore_robots': true trong Config nếu bạn đang kiểm thử nội bộ có sự cho phép.")

			// [CHỖ SAI HIỆN TẠI]: Bạn đang return nil, err (tức là trả về lỗi gốc của thư viện Colly)
			// return nil, err

			// [SỬA THÀNH ĐÚNG]: Phải trả về biến Sentinel Error thì Engine mới nhận diện được!
			return nil, ErrRobotsBlocked
		} else {
			logger.Log.Error("Crawler không thể truy cập trang gốc", zap.Error(err))
		}
		return nil, err
	}

	c.Wait()
	metrics.UrlsCrawledTotal.Add(float64(len(endpoints)))
	return endpoints, nil
}
