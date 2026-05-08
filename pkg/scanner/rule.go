package scanner

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"strings"
)

// ScanRule dùng chung cho SQLi và XSS
type ScanRule struct {
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	CWE        string            `json:"cwe"`
	Severity   string            `json:"severity"`
	Payloads   []string          `json:"payloads"`
	Signatures   []string          `json:"signatures"`
	FuzzParams   map[string]string `json:"fuzz_params"`
	Encoders     []string          `json:"encoders"`
	AntiContexts []string          `json:"anti_contexts"`
}

// ScanOptions chứa các tùy chọn điều khiển hành vi của Scanner
type ScanOptions struct {
	Strategy              string
	MaxPayloads           int
	DifferentialThreshold float64
}

// ApplyEncoders xử lý pipeline mã hóa linh hoạt dựa trên cấu hình JSON
func ApplyEncoders(payload string, encoders []string) string {
	if len(encoders) == 0 {
		// Mặc định an toàn nhất là url_encode
		encoders = []string{"url_encode"}
	}

	result := payload
	for _, enc := range encoders {
		switch enc {
		case "url_encode":
			// Encode chuẩn mực theo chuẩn URL để không làm gãy Request
			result = url.QueryEscape(result)
		case "hybrid_unescape":
			// Giải phóng các ký tự sát thương nhưng vẫn giữ form URL
			result = strings.ReplaceAll(result, "%27", "'")
			result = strings.ReplaceAll(result, "%22", "\"")
			result = strings.ReplaceAll(result, "%3C", "<")
			result = strings.ReplaceAll(result, "%3E", ">")
			result = strings.ReplaceAll(result, "%3B", ";")
			result = strings.ReplaceAll(result, "%2D", "-")
			result = strings.ReplaceAll(result, "%3D", "=")
			result = strings.ReplaceAll(result, "%2F", "/")
			result = strings.ReplaceAll(result, "%2A", "*")
			result = strings.ReplaceAll(result, "%28", "(")
			result = strings.ReplaceAll(result, "%29", ")")
		case "base64":
			result = base64.StdEncoding.EncodeToString([]byte(result))
		case "raw":
			// Không làm gì cả
			continue
		}
	}
	return result
}

// Cấu trúc dành riêng cho Security Headers
type HeaderCheck struct {
	CWE      string `json:"cwe"`
	Evidence string `json:"evidence"`
}

type HeaderRule struct {
	Name     string                 `json:"name"`
	Type     string                 `json:"type"`
	Severity string                 `json:"severity"`
	Checks   map[string]HeaderCheck `json:"checks"`
}

func LoadRuleFromFile(filepath string) (*ScanRule, error) {
	file, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	var rule ScanRule
	err = json.Unmarshal(file, &rule)
	return &rule, err
}

func LoadHeaderRuleFromFile(filepath string) (*HeaderRule, error) {
	file, err := os.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	var rule HeaderRule
	err = json.Unmarshal(file, &rule)
	return &rule, err
}
