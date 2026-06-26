package httpclient

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

var GlobalClient *http.Client

func init() {
	// Khởi tạo Dialer với timeout chuẩn
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 15 * time.Second,
	}

	// 1. Cấu hình Transport chuyên biệt cho Security Scanner
	customTransport := &http.Transport{
		// [ENTERPRISE STANDARD - Mạng Lưới]: Ưu tiên phân giải IPv4 (tcp4) để tránh lỗi IPv6 loopback trên Windows/Docker
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Luôn thử IPv4 trước (giải quyết triệt để lỗi localhost -> ::1)
			conn, err := dialer.DialContext(ctx, "tcp4", addr)
			if err == nil {
				return conn, nil
			}
			// Fallback về cấu hình mặc định nếu IPv4 thất bại
			return dialer.DialContext(ctx, network, addr)
		},

		// [TÍNH NĂNG SINH TỬ]: Bỏ qua xác thực chứng chỉ SSL/TLS
		// Cho phép quét các máy chủ nội bộ hoặc có chứng chỉ lỗi
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: strings.ToLower(os.Getenv("ALLOW_INVALID_TLS")) != "false",
			MinVersion:         tls.VersionTLS10,
		},

		// 2. Tối ưu hóa Connection Pool cho quá trình quét cường độ cao
		MaxIdleConns:        200,              // Mở rộng Pool để chứa toàn bộ 50-100 Worker
		MaxIdleConnsPerHost: 100,             // Chống việc liên tục đóng/mở kết nối TLS (Giảm 80% thời gian)
		IdleConnTimeout:     15 * time.Second, // Đóng kết nối nếu không dùng sau 15s (Phải nhỏ hơn KeepAlive Timeout của Tomcat/Nginx)

		// 3. Bảo vệ chống kẹt kết nối
		DisableKeepAlives:     false, // Bật KeepAlive để tái sử dụng TCP (Tăng tốc đáng kể)
		ExpectContinueTimeout: 1 * time.Second,
	}

	GlobalClient = &http.Client{
		Transport: customTransport,
		// Timeout tổng thể cho một Request (Chống treo khi mục tiêu không phản hồi)
		Timeout: 15 * time.Second,

		// Ngăn chặn tự động đi theo Redirect quá nhiều lần (Chống loop)
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return http.ErrUseLastResponse // Dừng ở lần thứ 10
			}
			// Copy Cookie and Authorization headers to preserve session across redirects
			if len(via) > 0 {
				if cookie := via[0].Header.Get("Cookie"); cookie != "" {
					req.Header.Set("Cookie", cookie)
				}
				if auth := via[0].Header.Get("Authorization"); auth != "" {
					req.Header.Set("Authorization", auth)
				}
			}
			return nil
		},
	}
}
