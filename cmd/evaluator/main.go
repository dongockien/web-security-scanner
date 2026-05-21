package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
)

var benchmarkRegex = regexp.MustCompile(`(BenchmarkTest\d+)`)

type VulnInstance struct {
	URL string `json:"url"`
}

type VulnGroup struct {
	Type      string         `json:"type"` // Cần lấy Type để đối chiếu chính xác
	Instances []VulnInstance `json:"instances"`
}

type APIResponse struct {
	Vulnerabilities []VulnGroup `json:"vulnerabilities"`
}

func extractBenchmarkID(urlStr string) string {
	matches := benchmarkRegex.FindStringSubmatch(urlStr)
	if len(matches) > 1 {
		return matches[1]
	}
	return ""
}

type CategoryStats struct {
	Category string
	TP       float64
	FP       float64
	FN       float64
	TN       float64
}

// isMatch kiểm tra xem loại lỗi DAST báo về có khớp với Category của OWASP hay không
func isMatch(csvCat string, dastTypes []string) bool {
	csvCat = strings.ToLower(csvCat)
	for _, dt := range dastTypes {
		dt = strings.ToLower(dt)
		// Map logic cho các nhóm lỗi
		if strings.Contains(dt, csvCat) {
			return true
		}
		if csvCat == "sqli" && strings.Contains(dt, "sql-injection") {
			return true
		}
		if csvCat == "xss" && strings.Contains(dt, "xss") {
			return true
		}
		if csvCat == "pathtraver" && (strings.Contains(dt, "path") || strings.Contains(dt, "lfi") || strings.Contains(dt, "traversal")) {
			return true
		}
		if csvCat == "cmdi" && (strings.Contains(dt, "cmd") || strings.Contains(dt, "command") || strings.Contains(dt, "rce")) {
			return true
		}
	}
	return false
}

func main() {
	if len(os.Args) < 3 {
		fmt.Println("Cách dùng: go run cmd/evaluator/main.go <file_json> <file_csv>")
		return
	}

	jsonFile := os.Args[1]
	csvFile := os.Args[2]

	jsonData, err := os.ReadFile(jsonFile)
	if err != nil {
		fmt.Printf("❌ Lỗi mở file JSON: %v\n", err)
		return
	}

	var response APIResponse
	if err := json.Unmarshal(jsonData, &response); err != nil {
		fmt.Printf("❌ Lỗi Parse JSON: %v\n", err)
		return
	}

	// Lưu danh sách CÁC LOẠI LỖ HỔNG (Types) tìm thấy trên mỗi URL
	foundVulns := make(map[string][]string)
	for _, group := range response.Vulnerabilities {
		// Bỏ qua Missing Header và Info Leak để không bị nhiễu kết quả Core
		if strings.Contains(strings.ToLower(group.Type), "header") || strings.Contains(strings.ToLower(group.Type), "info") {
			continue
		}

		for _, inst := range group.Instances {
			id := extractBenchmarkID(inst.URL)
			if id != "" {
				foundVulns[id] = append(foundVulns[id], group.Type)
			}
		}
	}

	csvData, err := os.Open(csvFile)
	if err != nil {
		fmt.Printf("❌ Lỗi mở file CSV: %v\n", err)
		return
	}
	defer csvData.Close()

	reader := csv.NewReader(csvData)
	reader.FieldsPerRecord = -1
	nameIdx, vulnIdx, catIdx := -1, -1, -1

	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		for i, h := range record {
			lowerH := strings.ToLower(strings.TrimSpace(h))
			if strings.Contains(lowerH, "test name") || strings.Contains(lowerH, "testname") {
				nameIdx = i
			}
			if strings.Contains(lowerH, "vulnerability") {
				vulnIdx = i
			}
			if strings.Contains(lowerH, "category") {
				catIdx = i
			}
		}
		if nameIdx != -1 && vulnIdx != -1 && catIdx != -1 {
			break
		}
	}

	catStats := make(map[string]*CategoryStats)
	var tp, fp, fn, tn float64
	totalTests := 0

	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if len(record) <= nameIdx || len(record) <= vulnIdx || len(record) <= catIdx {
			continue
		}

		testName := strings.TrimSpace(record[nameIdx])
		category := strings.TrimSpace(record[catIdx])
		isRealVuln := strings.ToLower(strings.TrimSpace(record[vulnIdx])) == "true"

		if testName == "" || !strings.HasPrefix(testName, "BenchmarkTest") {
			continue
		}

		if _, exists := catStats[category]; !exists {
			catStats[category] = &CategoryStats{Category: category}
		}

		stats := catStats[category]
		totalTests++

		// ĐỐI CHIẾU CHÉO: Có tìm thấy lỗi không? Và Lỗi đó có KHỚP với đề bài không?
		dastVulnTypes := foundVulns[testName]
		systemFound := isMatch(category, dastVulnTypes)

		if isRealVuln {
			if systemFound {
				tp++
				stats.TP++
			} else {
				fn++
				stats.FN++
			}
		} else {
			if systemFound {
				fp++
				stats.FP++
			} else {
				tn++
				stats.TN++
			}
		}
	}

	precision := 0.0
	if (tp + fp) > 0 {
		precision = tp / (tp + fp)
	}
	recall := 0.0
	if (tp + fn) > 0 {
		recall = tp / (tp + fn)
	}
	f1 := 0.0
	if (precision + recall) > 0 {
		f1 = 2 * (precision * recall) / (precision + recall)
	}

	specificity := 0.0
	if (tn + fp) > 0 {
		specificity = tn / (tn + fp)
	}

	youden := recall + specificity - 1

	fmt.Printf("\n📊 [KẾT QUẢ ĐÁNH GIÁ TỔNG THỂ]\n")
	fmt.Printf("----------------------------------\n")
	fmt.Printf("Tổng số Test:  %v\n", totalTests)
	fmt.Printf("True Positive: %.0f\n", tp)
	fmt.Printf("False Positive: %.0f (Báo sai)\n", fp)
	fmt.Printf("True Negative: %.0f\n", tn)
	fmt.Printf("False Negative: %.0f (Bỏ lỡ)\n", fn)
	fmt.Printf("----------------------------------\n")
	fmt.Printf("Độ chính xác (Precision): %.2f%%\n", precision*100)
	fmt.Printf("Độ nhạy (Recall):        %.2f%%\n", recall*100)
	fmt.Printf("Chỉ số F1:               %.2f%%\n", f1*100)
	fmt.Printf("Độ đặc hiệu (Specificity): %.2f%%\n", specificity*100)
	fmt.Printf("Chỉ số Youden (J):        %.3f (Mục tiêu > 0.5)\n", youden)
	fmt.Printf("----------------------------------\n")

	fmt.Printf("\n📂 [CHI TIẾT THEO CATEGORY]\n")
	fmt.Printf("%-15s | %-5s | %-5s | %-5s | %-5s | %-8s\n", "Category", "TP", "FP", "TN", "FN", "Score")
	fmt.Printf("------------------------------------------------------------------\n")

	var sortedCats []string
	for k := range catStats {
		sortedCats = append(sortedCats, k)
	}
	sort.Strings(sortedCats)

	for _, k := range sortedCats {
		s := catStats[k]
		score := 0.0
		total := s.TP + s.FP + s.TN + s.FN
		if total > 0 {
			score = (s.TP + s.TN) / total
		}
		fmt.Printf("%-15s | %-5.0f | %-5.0f | %-5.0f | %-5.0f | %.2f%%\n",
			s.Category, s.TP, s.FP, s.TN, s.FN, score*100)
	}
}

