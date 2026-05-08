package scanner

import (
	"regexp"
	"strings"
)

var placeholderRegex = regexp.MustCompile(`(?i)^(BenchmarkTest\d+|placeholder|test|id|val|arg|value|item|key|admin|user|pass|password)$`)

// GenerateFuzzValues tạo ra danh sách các giá trị biến thể để chèn vào tham số.
// oVal: Giá trị gốc của tham số.
// payload: Mã độc cần chèn.
// strategy: Chiến thuật quét (fast, deep, enterprise).
func GenerateFuzzValues(oVal, payload, strategy string) []string {
	// [LAYER 1: PLACEHOLDER DETECTION]
	// Nếu giá trị gốc là placeholder hoặc quá ngắn, luôn luôn Replace hoàn toàn.
	if oVal == "" || len(oVal) <= 3 || placeholderRegex.MatchString(oVal) {
		return []string{payload}
	}

	switch strings.ToLower(strategy) {
	case "deep":
		// Deep: Thử cả Replace và Append
		return []string{payload, oVal + payload}
	case "enterprise":
		// Enterprise: Thử cả Replace, Append và Prefix
		return []string{payload, oVal + payload, payload + oVal}
	default:
		// Fast (Default): Chỉ Replace (Chiến thuật thắng lợi của bản Custom)
		return []string{payload}
	}
}
