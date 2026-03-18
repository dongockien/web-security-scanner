package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/gocolly/colly"
	"github.com/gocolly/colly/extensions"
	"go.uber.org/zap"
)

// RunCrawler cào toàn bộ URL và bóc tách các tham số (Endpoint) có khả năng bị tấn công
func RunCrawler(targetURL string, maxDepth int, scanID string, cookies map[string]string, excludePaths []string) ([]domain.Endpoint, error) { // Thay đổi kiểu trả về
	var endpoints []domain.Endpoint
	var mu sync.Mutex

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

	if len(cookies) > 0 {
		var httpCookies []*http.Cookie
		for k, v := range cookies {
			httpCookies = append(httpCookies, &http.Cookie{
				Name:  k,
				Value: v,
			})
		}
		_ = c.SetCookies(targetURL, httpCookies)
	}

	c.OnError(func(r *colly.Response, err error) {
		logger.Log.Warn("Crawler gặp trở ngại", zap.String("url", r.Request.URL.String()), zap.Error(err))
	})

	c.OnResponse(func(r *colly.Response) {
		logger.Log.Info("Crawler tải trang", zap.String("url", r.Request.URL.String()), zap.Int("status", r.StatusCode))
	})

	// BỘ LỌC REDIS 1: Ngăn Colly tải lại cùng một URL nhiều lần để tiết kiệm băng thông
	c.OnRequest(func(r *colly.Request) {
		ctx := context.Background()
		link := r.URL.String()
		redisKey := fmt.Sprintf("scan:%s:visited_urls", scanID)
		added, err := myredis.Client.SAdd(ctx, redisKey, link).Result()
		if err == nil && added > 0 {
			myredis.Client.Expire(ctx, redisKey, 24*time.Hour)
		} else {
			r.Abort()
		}
	})

	// Hàm Helper: Lưu Endpoint và dùng Redis để lọc các Endpoint trùng lặp cấu trúc
	addEndpoint := func(ep domain.Endpoint) {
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
			logger.Log.Debug("Phát hiện bề mặt tấn công mới", zap.String("url", ep.URL), zap.String("method", ep.Method))
		}
	}

	// LOGIC MỚI 1: Bóc tách thẻ Form để lấy tham số POST/GET
	c.OnHTML("form", func(e *colly.HTMLElement) {
		action := e.Attr("action")
		method := strings.ToUpper(e.Attr("method"))
		if method == "" {
			method = "GET"
		}

		absoluteURL := e.Request.AbsoluteURL(action)
		if absoluteURL == "" {
			return
		}

		var params []string
		e.ForEach("input, textarea, select", func(_ int, el *colly.HTMLElement) {
			name := el.Attr("name")
			if name != "" { // Đã bỏ logic lọc submit
				params = append(params, name)
			}
		})

		addEndpoint(domain.Endpoint{
			URL:    absoluteURL,
			Method: method,
			Params: params,
		})
	})

	// LOGIC MỚI 2: Phân tích link a[href] để lấy tham số Query String và đi tiếp
	c.OnHTML("a[href]", func(e *colly.HTMLElement) {
		link := e.Request.AbsoluteURL(e.Attr("href"))
		if link != "" {
			e.Request.Visit(link)

			u, err := url.Parse(link)
			if err == nil && u.RawQuery != "" {
				var params []string
				for key := range u.Query() {
					params = append(params, key)
				}
				addEndpoint(domain.Endpoint{
					URL:    link,
					Method: "GET",
					Params: params,
				})
			}
		}
	})

	logger.Log.Info("Crawler bắt đầu xâm nhập", zap.String("target", targetURL))
	err = c.Visit(targetURL)
	if err != nil {
		logger.Log.Error("Crawler không thể truy cập trang gốc", zap.Error(err))
		return nil, err
	}

	c.Wait()
	return endpoints, nil
}
