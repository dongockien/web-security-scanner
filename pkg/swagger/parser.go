package swagger

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/getkin/kin-openapi/openapi3"
	"go.uber.org/zap"
)

var pathParamRegex = regexp.MustCompile(`\{([^}]+)\}`)

// ParseOpenAPI: Đã nhận thêm context (chống treo) và scanID (để lọc trùng Redis)
func ParseOpenAPI(ctx context.Context, swaggerURL string, scanID string) ([]domain.Endpoint, error) {
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	logger.Log.Info("Swagger Parser đang phân tích bản thiết kế", zap.String("url", swaggerURL))

	parsedURL, err := url.Parse(swaggerURL)
	if err != nil {
		logger.Log.Error("URL Swagger không hợp lệ", zap.Error(err))
		return nil, err
	}

	// TẠO TIMEOUT BẰNG GOROUTINE & CHANNEL (Thay vì dựa vào thư viện)
	timeoutCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	type loadResult struct {
		doc *openapi3.T
		err error
	}
	resultCh := make(chan loadResult, 1)

	go func() {
		// Gọi hàm mặc định của thư viện bên trong một tiểu trình
		d, e := loader.LoadFromURI(parsedURL)
		resultCh <- loadResult{doc: d, err: e}
	}()

	var doc *openapi3.T
	select {
	case <-timeoutCtx.Done():
		logger.Log.Error("Lỗi tải Swagger JSON: Vượt quá thời gian chờ (Timeout 30s)")
		return nil, fmt.Errorf("timeout khi tải Swagger file")
	case res := <-resultCh:
		if res.err != nil {
			logger.Log.Error("Lỗi tải hoặc parse Swagger JSON", zap.Error(res.err))
			return nil, res.err
		}
		doc = res.doc
	}

	if doc == nil {
		return nil, fmt.Errorf("tài liệu Swagger trả về rỗng (nil)")
	}

	var endpoints []domain.Endpoint
	baseURL := extractBaseURL(swaggerURL, doc)

	for path, pathItem := range doc.Paths.Map() {
		ops := map[string]*openapi3.Operation{
			"GET":    pathItem.Get,
			"POST":   pathItem.Post,
			"PUT":    pathItem.Put,
			"PATCH":  pathItem.Patch,
			"DELETE": pathItem.Delete,
		}
		for method, op := range ops {
			if op == nil {
				continue
			}

			var params []string
			var contentType string
			payloadFormat := domain.FormatQuery
			isMutating := false

			if method != "GET" && method != "HEAD" && method != "OPTIONS" {
				isMutating = true
				// BẢN VÁ ENTERPRISE: Nếu là API POST/PUT, mặc định nó là JSON (Trừ khi bị ghi đè)
				payloadFormat = domain.FormatJSON
				contentType = "application/json"
			}
			// 1. Trích xuất Path & Query Parameters (Hỗ trợ cả Swagger 2.0 'in: body')
			for _, p := range op.Parameters {
				if p.Value != nil {
					params = append(params, p.Value.Name)

					// Hỗ trợ Swagger 2.0 cũ: Tham số Body giấu trong Parameters
					if p.Value.In == "body" && p.Value.Schema != nil && p.Value.Schema.Value != nil {
						params = append(params, extractProperties(p.Value.Schema.Value, "")...)
						payloadFormat = domain.FormatJSON
						contentType = "application/json"
					}
				}
			}

			if op.RequestBody != nil && op.RequestBody.Value != nil {
				for contentKey, mediaType := range op.RequestBody.Value.Content {
					lowerKey := strings.ToLower(contentKey)
					// Bắt trọn mọi loại định dạng gửi form
					// if strings.Contains(contentKey, "json") ||
					// 	strings.Contains(contentKey, "form") ||
					// 	strings.Contains(contentKey, "x-www-form-urlencoded") ||
					// 	strings.Contains(contentKey, "multipart") {
					if strings.Contains(lowerKey, "json") {
						contentType = "application/json"
						payloadFormat = domain.FormatJSON
					} else if strings.Contains(lowerKey, "x-www-form-urlencoded") {
						contentType = "application/x-www-form-urlencoded"
						payloadFormat = domain.FormatFormData
					} else if strings.Contains(lowerKey, "multipart") {
						contentType = "multipart/form-data"
						payloadFormat = domain.FormatMultipart
					}

					if mediaType.Schema != nil && mediaType.Schema.Value != nil {
						params = append(params, extractProperties(mediaType.Schema.Value, "")...)
					}
					if payloadFormat == domain.FormatJSON {
						break
					}
				}
			}

			resolvedPath := pathParamRegex.ReplaceAllStringFunc(path, func(s string) string {
				return "1"
			})

			fullURL := baseURL + resolvedPath

			ep := domain.Endpoint{
				URL:           fullURL,
				Method:        method,
				Params:        params,
				ContentType:   contentType,
				PayloadFormat: payloadFormat,
				IsMutating:    isMutating,
			}

			// FIX 3.1: Cơ chế Deduplication bằng Redis (Giống hệt Crawler)
			hash := ep.GenerateHash()
			redisKey := fmt.Sprintf("scan:%s:endpoints", scanID)

			// Chỉ thêm vào danh sách nếu cấu trúc này chưa từng xuất hiện trong Redis
			added, err := myredis.Client.SAdd(context.Background(), redisKey, hash).Result()
			if err == nil && added > 0 {
				myredis.Client.Expire(context.Background(), redisKey, 24*time.Hour)
				endpoints = append(endpoints, ep)
				logger.Log.Debug("Bóc tách API thành công",
					zap.String("endpoint", fullURL),
					zap.String("method", method),
					zap.String("format", payloadFormat),
				)
			} else {
				logger.Log.Debug("Đã bỏ qua API trùng lặp cấu trúc", zap.String("endpoint", fullURL))
			}
		}
	}
	logger.Log.Info("Swagger Parser hoàn tất", zap.Int("total_api_endpoints", len(endpoints)))
	return endpoints, nil
}

func extractProperties(schema *openapi3.Schema, prefix string) []string {
	var names []string
	for name, prop := range schema.Properties {
		fullKey := name
		if prefix != "" {
			fullKey = prefix + "." + name
		}
		names = append(names, fullKey)

		if prop.Value != nil && prop.Value.Type != nil && prop.Value.Type.Is("object") && len(prop.Value.Properties) > 0 {
			names = append(names, extractProperties(prop.Value, fullKey)...)
		}
	}
	return names
}

func extractBaseURL(swaggerURL string, doc *openapi3.T) string {
	u, err := url.Parse(swaggerURL)
	if err != nil {
		return ""
	}
	baseScheme := u.Scheme
	if baseScheme == "" {
		baseScheme = "https"
	}
	baseHost := u.Host

	if len(doc.Servers) > 0 {
		srv := doc.Servers[0].URL
		if strings.HasPrefix(srv, "//") {
			return baseScheme + ":" + srv
		}
		if strings.HasPrefix(srv, "http") {
			return srv
		}
		return baseScheme + "://" + strings.TrimRight(baseHost, "/") + "/" + strings.TrimLeft(srv, "/")
	}
	return baseScheme + "://" + baseHost
}
