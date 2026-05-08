package scanner

import (
	"testing"
)

func TestGenerateFuzzValues(t *testing.T) {
	tests := []struct {
		name     string
		oVal     string
		payload  string
		strategy string
		expected []string
	}{
		{
			name:     "Placeholder replacement (BenchmarkTest)",
			oVal:     "BenchmarkTest123",
			payload:  "' OR 1=1",
			strategy: "deep",
			expected: []string{"' OR 1=1"},
		},
		{
			name:     "Short value replacement",
			oVal:     "id",
			payload:  "<script>alert(1)</script>",
			strategy: "deep",
			expected: []string{"<script>alert(1)</script>"},
		},
		{
			name:     "Normal value - Fast strategy",
			oVal:     "normal_user",
			payload:  "{{7*7}}",
			strategy: "fast",
			expected: []string{"{{7*7}}"},
		},
		{
			name:     "Normal value - Deep strategy",
			oVal:     "admin",
			payload:  "fuzz",
			strategy: "deep",
			expected: []string{"fuzz"}, // "admin" is in placeholderRegex
		},
		{
			name:     "Real Normal value - Deep strategy",
			oVal:     "long_user_name",
			payload:  "fuzz",
			strategy: "deep",
			expected: []string{"fuzz", "long_user_namefuzz"},
		},
		{
			name:     "Real Normal value - Enterprise strategy",
			oVal:     "long_user_name",
			payload:  "fuzz",
			strategy: "enterprise",
			expected: []string{"fuzz", "long_user_namefuzz", "fuzzlong_user_name"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GenerateFuzzValues(tt.oVal, tt.payload, tt.strategy)
			if len(got) != len(tt.expected) {
				t.Errorf("GenerateFuzzValues() length = %v, want %v", len(got), len(tt.expected))
				return
			}
			for i := range got {
				if got[i] != tt.expected[i] {
					t.Errorf("GenerateFuzzValues() [%d] = %v, want %v", i, got[i], tt.expected[i])
				}
			}
		})
	}
}
