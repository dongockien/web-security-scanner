package domain

type ScanConfig struct {
	Cookies               map[string]string `json:"cookies"`
	Headers               map[string]string `json:"headers,omitempty"`
	ExcludePaths          []string          `json:"exclude_paths"`
	RPS                   *int              `json:"rate_limit"`
	ScanType              string            `json:"scan_type"`
	IgnoreRobots          *bool             `json:"ignore_robots"`
	SafeMode              *bool             `json:"safe_mode"`
	DeduplicateHeaders    *bool             `json:"deduplicate_headers"`
	HeaderZoneDepth       *int              `json:"header_zone_depth"`
	FuzzStrategy          string            `json:"fuzz_strategy"`
	FastPayloadCount      *int              `json:"fast_payload_count"`
	MaxDepth              *int              `json:"max_depth"`
	DifferentialThreshold *float64          `json:"differential_threshold"`
	Login                 *LoginConfig      `json:"login,omitempty"`
	ProtectedURL          string            `json:"protected_url,omitempty"`

	// Enterprise Crawl Budget
	MaxEndpoints        int `json:"max_endpoints"`
	MaxURLs             int `json:"max_urls"`
	MaxSamePathVariants int `json:"max_same_path_variants"`
}

type LoginConfig struct {
	URL           string `json:"url"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	UsernameField string `json:"username_field,omitempty"`
	PasswordField string `json:"password_field,omitempty"`
}

// GetDefaultScanPolicy trả về cấu hình an toàn mặc định theo tiêu chuẩn Enterprise.
func GetDefaultScanPolicy() ScanConfig {
	t, f := true, false
	rps, depth := 20, 3
	headerDepth, fastPayloadCount := 1, 5
	diffThreshold := 0.05

	return ScanConfig{
		IgnoreRobots:          &t,
		SafeMode:              &f,
		DeduplicateHeaders:    &t,
		RPS:                   &rps,
		MaxDepth:              &depth,
		HeaderZoneDepth:       &headerDepth,
		ScanType:              "web",
		FuzzStrategy:          "fast",
		FastPayloadCount:      &fastPayloadCount,
		DifferentialThreshold: &diffThreshold,

		// Crawl Budgets mặc định tránh OOM
		MaxEndpoints:        1000,
		MaxURLs:             2000,
		MaxSamePathVariants: 10,
	}
}

// HydrateScanConfig: Hợp nhất mặc định + User Override
func HydrateScanConfig(user ScanConfig) ScanConfig {
	cfg := GetDefaultScanPolicy()
	if user.IgnoreRobots != nil {
		cfg.IgnoreRobots = user.IgnoreRobots
	}
	if user.SafeMode != nil {
		cfg.SafeMode = user.SafeMode
	}
	if user.DeduplicateHeaders != nil {
		cfg.DeduplicateHeaders = user.DeduplicateHeaders
	}
	if user.RPS != nil {
		cfg.RPS = user.RPS
	}
	if user.MaxDepth != nil {
		cfg.MaxDepth = user.MaxDepth
	}
	if user.HeaderZoneDepth != nil {
		cfg.HeaderZoneDepth = user.HeaderZoneDepth
	}
	if user.ScanType != "" {
		cfg.ScanType = user.ScanType
	}
	if user.FuzzStrategy != "" {
		cfg.FuzzStrategy = user.FuzzStrategy
	}
	if user.FastPayloadCount != nil {
		cfg.FastPayloadCount = user.FastPayloadCount
	}
	if user.DifferentialThreshold != nil {
		cfg.DifferentialThreshold = user.DifferentialThreshold
	}

	cfg.Cookies = user.Cookies
	cfg.Headers = user.Headers
	cfg.ExcludePaths = user.ExcludePaths
	cfg.Login = user.Login
	if user.ProtectedURL != "" {
		cfg.ProtectedURL = user.ProtectedURL
	}

	if user.MaxEndpoints > 0 {
		cfg.MaxEndpoints = user.MaxEndpoints
	}
	if user.MaxURLs > 0 {
		cfg.MaxURLs = user.MaxURLs
	}
	if user.MaxSamePathVariants > 0 {
		cfg.MaxSamePathVariants = user.MaxSamePathVariants
	}

	return cfg
}
