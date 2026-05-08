package httpclient

import (
	"crypto/tls"
	"net/http"
	"time"
)

var GlobalClient *http.Client

func init() {
	// 1. Cấu hình Transport chuyên biệt cho Security Scanner
	customTransport := &http.Transport{
		// [TÍNH NĂNG SINH TỬ]: Bỏ qua xác thực chứng chỉ SSL/TLS
		// Cho phép quét các máy chủ nội bộ hoặc có chứng chỉ lỗi
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		},

		// 2. Tối ưu hóa Connection Pool cho quá trình quét cường độ cao
		MaxIdleConns:        200,              // Mở rộng Pool để chứa toàn bộ 50-100 Worker
		MaxIdleConnsPerHost: 200,              // Chống việc liên tục đóng/mở kết nối TLS (Giảm 80% thời gian)
		IdleConnTimeout:     90 * time.Second, // Đóng kết nối nếu không dùng sau 90s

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
			return nil
		},
	}
}
