package crawler

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/gocolly/colly"
	"github.com/gocolly/colly/extensions"
	"go.uber.org/zap"
)

func normalizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL // Nếu lỗi parse, trả về nguyên gốc để hệ thống tự xử lý sau
	}
	u.Fragment = "" // Tước bỏ hoàn toàn dấu neo (#)
	return u.String()
}

// RunCrawler cào toàn bộ URL và bóc tách các tham số (Endpoint) có khả năng bị tấn công
func RunCrawler(targetURL string, maxDepth int, scanID string, cookies map[string]string, excludePaths []string, ignoreRobots bool) ([]domain.Endpoint, error) {
	var endpoints []domain.Endpoint
	var mu sync.Mutex

	var urlCount int32
	const maxURLs = 500
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	hostWithPort := parsedURL.Host
	hostWithoutPort := parsedURL.Hostname()

	c := colly.NewCollector(
		colly.MaxDepth(maxDepth),
		colly.Async(true),
		colly.AllowedDomains(hostWithPort, hostWithoutPort),
	)

	// Áp dụng công tắc VIP (Xóa bỏ dòng gán = false vô lý)
	c.IgnoreRobotsTxt = ignoreRobots

	extensions.RandomUserAgent(c)

	c.SetRequestTimeout(60 * time.Second)

	c.Limit(&colly.LimitRule{
		DomainGlob:  "*",
		Parallelism: 5,
		RandomDelay: 1 * time.Second,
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

	c.OnResponse(func(r *colly.Response) {
		logger.Log.Info("Crawler tải trang", zap.String("url", r.Request.URL.String()), zap.Int("status", r.StatusCode))
	})

	// BỘ LỌC 1: Ngăn Colly tải lại cùng một URL và chặn vòng lặp vô tận
	c.OnRequest(func(r *colly.Request) {
		currentCount := atomic.AddInt32(&urlCount, 1)
		if currentCount > maxURLs {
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
			endpoints = append(endpoints, ep)
			mu.Unlock()
			myredis.Client.Expire(ctx, redisKey, 24*time.Hour)
			logger.Log.Debug("Phát hiện bề mặt tấn công mới", zap.String("url", ep.URL), zap.String("method", ep.Method), zap.Int("params_count", len(ep.Params)))
		}
	}

	if parsedURL.RawQuery != "" {
		var seedParams []string
		for key := range parsedURL.Query() {
			seedParams = append(seedParams, key)
		}
		addEndpoint(domain.Endpoint{
			URL:           targetURL,
			Method:        "GET",
			Params:        seedParams,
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

		if absoluteURL == "" {
			return
		}

		var params []string
		e.ForEach("input, textarea, select", func(_ int, el *colly.HTMLElement) {
			name := el.Attr("name")
			if name != "" {
				params = append(params, name)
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

	// FIX 2: Phát lệnh Visit ở cuối cùng và in log đúng chuẩn của Reviewer
	err = c.Visit(targetURL)
	if err != nil {
		if strings.Contains(err.Error(), "blocked by robots.txt") {
			logger.Log.Warn("Crawler bị chặn bởi robots.txt của máy chủ!", zap.String("target", targetURL))
			logger.Log.Info("Mẹo: Hãy set 'ignore_robots': true trong Config nếu bạn đang kiểm thử nội bộ có sự cho phép.")
		} else {
			logger.Log.Error("Crawler không thể truy cập trang gốc", zap.Error(err))
		}
		return nil, err
	}

	c.Wait()
	metrics.UrlsCrawledTotal.Add(float64(len(endpoints)))
	return endpoints, nil
}
