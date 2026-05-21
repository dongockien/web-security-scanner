package domain

type ScanConfig struct {
	Cookies               map[string]string `json:"cookies"`
	ExcludePaths          []string          `json:"exclude_paths"`
	RPS                   int               `json:"rate_limit"`
	ScanType              string            `json:"scan_type"`
	IgnoreRobots          bool              `json:"ignore_robots"`
	SafeMode              bool              `json:"safe_mode"`
	DeduplicateHeaders    bool              `json:"deduplicate_headers"`
	HeaderZoneDepth       int               `json:"header_zone_depth"`
	FuzzStrategy          string            `json:"fuzz_strategy"`
	FastPayloadCount      int               `json:"fast_payload_count"`
	MaxDepth              int               `json:"max_depth"`
	DifferentialThreshold float64           `json:"differential_threshold"`
	Login                 *LoginConfig      `json:"login,omitempty"`
	
	// Enterprise Crawl Budget
	MaxEndpoints          int               `json:"max_endpoints"`
	MaxURLs               int               `json:"max_urls"`
	MaxSamePathVariants   int               `json:"max_same_path_variants"`
}

type LoginConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// NewDefaultScanConfig trả về cấu hình an toàn mặc định theo tiêu chuẩn Enterprise.
func NewDefaultScanConfig() ScanConfig {
	return ScanConfig{
		RPS:                   10,
		MaxDepth:              3,
		ScanType:              "full",
		IgnoreRobots:          true, // Mặc định Scanner thường bỏ qua robots để quét sâu
		SafeMode:              false,
		DeduplicateHeaders:    true,
		HeaderZoneDepth:       1,
		FuzzStrategy:          "fast",
		FastPayloadCount:      5,
		DifferentialThreshold: 0.05,
		
		// Crawl Budgets mặc định tránh OOM
		MaxEndpoints:          1000,
		MaxURLs:               2000,
		MaxSamePathVariants:   10,
	}
}
