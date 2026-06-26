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

	var variants []string
	strat := strings.ToLower(strategy)

	// 1. Luôn luôn có Replace (Mọi chế độ)
	variants = append(variants, payload)

	// 2. Deep & Enterprise hỗ trợ Append
	if strat == "deep" || strat == "enterprise" {
		variants = append(variants, oVal+payload)
	}

	// 3. Chỉ Enterprise hỗ trợ Prefix
	if strat == "enterprise" {
		variants = append(variants, payload+oVal)
	}

	return variants
}


