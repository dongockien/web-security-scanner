package domain

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

// Endpoint đại diện cho một điểm mù (Attack Surface) có thể bị tấn công trên website
type Endpoint struct {
	URL    string   `json:"url"`
	Method string   `json:"method"` // GET hoặc POST
	Params []string `json:"params"` // Danh sách các tham số (ví dụ: ["id", "username", "password"])
}

// GenerateHash tạo ra một chuỗi Hash duy nhất để lọc trùng lặp (Deduplication)
// Ví dụ: 10 bài viết cùng cấu trúc ?id=... sẽ chỉ được quét 1 lần để tối ưu tài nguyên
func (e *Endpoint) GenerateHash() string {
	// Bóc tách URL gốc bỏ qua query string để gom nhóm
	baseURL := strings.Split(e.URL, "?")[0]

	// Sắp xếp tham số để đảm bảo tính nhất quán (id,name giống name,id)
	sortedParams := make([]string, len(e.Params))
	copy(sortedParams, e.Params)
	sort.Strings(sortedParams)

	paramStr := strings.Join(sortedParams, ",")
	rawString := fmt.Sprintf("%s|%s|%s", baseURL, e.Method, paramStr)

	hash := sha256.Sum256([]byte(rawString))
	return fmt.Sprintf("%x", hash)
}
