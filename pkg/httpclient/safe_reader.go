package httpclient

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Giới hạn đọc tối đa 2MB mỗi response để ngăn chặn RAM Spike và GC Pressure
const MaxBodyReadSize = 2 * 1024 * 1024

// ReadSafeResponseBody đọc response body an toàn với Content-Type filtering và LimitReader.
func ReadSafeResponseBody(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, fmt.Errorf("empty response or body")
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))

	// Lọc bỏ file nhị phân tĩnh lớn để tiết kiệm Bandwidth, CPU và RAM
	if strings.Contains(contentType, "image/") ||
		strings.Contains(contentType, "video/") ||
		strings.Contains(contentType, "audio/") ||
		strings.Contains(contentType, "application/pdf") ||
		strings.Contains(contentType, "application/zip") ||
		strings.Contains(contentType, "application/octet-stream") ||
		strings.Contains(contentType, "font/") ||
		strings.Contains(contentType, "model/") ||
		strings.Contains(contentType, "application/vnd.") {
		return []byte{}, nil
	}

	// Đảm bảo Stream tự ngắt ở MaxBodyReadSize ngay cả khi server bị lỗi gzip bomb (deflate)
	limitedReader := io.LimitReader(resp.Body, MaxBodyReadSize)
	return io.ReadAll(limitedReader)
}
