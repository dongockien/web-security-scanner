package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
	Params []string `json:"params"` // Danh sách các tham số (ví dụ: ["id", "username", "password"])

	// ContentType quy định Header Content-Type khi Fuzzer gửi Request
	ContentType string `json:"content_type"`

	// ContentFormat chỉ định Fuzzer cách đóng gói mã độc (Ném vào URL hay gói thành Json)
	PayloadFormat string `json:"payload_format"`

	// IsMutating (Cờ an toàn): True nếu là POST/PUT/DELETE.
	// Phục vụ tính năng Safe Mode (Chỉ quét GET) ở môi trường Production của khách hàng
	IsMutating bool `json:"is_mutating"`
}

// GenerateHash tạo ra một chuỗi Hash duy nhất để lọc trùng lặp (Deduplication)
// Ví dụ: 10 bài viết cùng cấu trúc ?id=... sẽ chỉ được quét 1 lần để tối ưu tài nguyên
func (e *Endpoint) GenerateHash() string {
	// Bóc tách URL gốc bỏ qua query string để gom nhóm
	// baseURL := strings.Split(e.URL, "?")[0]

	// Sắp xếp tham số để đảm bảo tính nhất quán (id,name giống name,id)
	sortedParams := make([]string, len(e.Params))
	copy(sortedParams, e.Params)
	sort.Strings(sortedParams)

	// paramStr := strings.Join(sortedParams, ",")
	raw := fmt.Sprintf("%s|%s|%s|%s",
		strings.ToLower(e.URL),
		strings.ToUpper(e.Method),
		strings.Join(sortedParams, ","),
		e.PayloadFormat,
	)
	// rawString := fmt.Sprintf("%s|%s|%s", baseURL, e.Method, paramStr)

	hash := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(hash[:])
}
