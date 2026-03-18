package scanner

import (
	"encoding/json"
	"os"
)

// ScanRule dùng chung cho SQLi và XSS
type ScanRule struct {
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	CWE        string            `json:"cwe"`
	Severity   string            `json:"severity"`
	Payloads   []string          `json:"payloads"`
	Signatures []string          `json:"signatures"`
	FuzzParams map[string]string `json:"fuzz_params"`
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
