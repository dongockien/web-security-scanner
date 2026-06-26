package scanner

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

// ScanRule dùng chung cho SQLi và XSS
type ScanRule struct {
	Name         string            `json:"name"`
	Type         string            `json:"type"`
	CWE          string            `json:"cwe"`
	Severity     string            `json:"severity"`
	Payloads     []string          `json:"payloads"`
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
	MaxXSSSafeCapping     int
	MaxQLiSafeCapping    int
	MaxSecondaryCapping   int
	MaxConcurrency        int
}

// ApplyEncoders xử lý pipeline mã hóa linh hoạt dựa trên cấu hình JSON
func ApplyEncoders(payload string, encoders []string) string {
	if len(encoders) == 0 {
		return payload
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

func LoadRuleFromBytes(data []byte) (*ScanRule, error) {
	var rule ScanRule
	err := json.Unmarshal(data, &rule)
	return &rule, err
}

func LoadHeaderRuleFromBytes(data []byte) (*HeaderRule, error) {
	var rule HeaderRule
	err := json.Unmarshal(data, &rule)
	return &rule, err
}
