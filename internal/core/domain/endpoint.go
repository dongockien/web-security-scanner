package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

const (
	FormatQuery     = "query"
	FormatFormData  = "form_data"
	FormatJSON      = "json"
	FormatMultipart = "multipart"
)

// Endpoint đại diện cho một điểm mù (Attack Surface) có thể bị tấn công trên website
type Endpoint struct {
	URL    string   `json:"url"`
	Method string   `json:"method"` // GET hoặc POST
	Params []string `json:"params"` // Danh sách tên tham số (để tương thích ngược)
	ParamData map[string]string `json:"param_data"` // Lưu cặp Name:DefaultValue (để Fuzzer thông minh hơn)

	// ContentType quy định Header Content-Type khi Fuzzer gửi Request
	ContentType string `json:"content_type"`

	// ContentFormat chỉ định Fuzzer cách đóng gói mã độc (Ném vào URL hay gói thành Json)
	PayloadFormat string `json:"payload_format"`

	// IsMutating (Cờ an toàn): True nếu là POST/PUT/DELETE.
	// Phục vụ tính năng Safe Mode (Chỉ quét GET) ở môi trường Production của khách hàng
	IsMutating bool `json:"is_mutating"`

	// Cookies lưu danh sách các Cookie đi kèm Endpoint này để Fuzzer có thể tấn công vào Cookie
	Cookies map[string]string `json:"cookies"`
}

// GenerateHash tạo ra một chuỗi Hash duy nhất để lọc trùng lặp (Deduplication)
// Ví dụ: 10 bài viết cùng cấu trúc ?id=... sẽ chỉ được quét 1 lần để tối ưu tài nguyên
func (e *Endpoint) GenerateHash() string {
	// [OPTIMIZATION]: Băm dựa trên cấu trúc (URL Path + Method + Param Names)
	// Loại bỏ giá trị (Query Values) để tránh quét lặp lại cùng một logic ứng dụng
	u, err := url.Parse(e.URL)
	baseURL := e.URL
	if err == nil {
		baseURL = u.Scheme + "://" + u.Host + u.Path
	}

	// Sắp xếp tên tham số để đảm bảo tính nhất quán
	var keys []string
	if len(e.ParamData) > 0 {
		for k := range e.ParamData {
			keys = append(keys, k)
		}
	} else {
		keys = e.Params
	}
	sort.Strings(keys)

	// Sắp xếp tên cookie
	var cookieKeys []string
	for k := range e.Cookies {
		cookieKeys = append(cookieKeys, k)
	}
	sort.Strings(cookieKeys)

	raw := fmt.Sprintf("%s|%s|%s|%s|%s",
		strings.ToLower(baseURL),
		strings.ToUpper(e.Method),
		strings.Join(keys, ","),
		strings.Join(cookieKeys, ","),
		e.PayloadFormat,
	)

	hash := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(hash[:])
}
