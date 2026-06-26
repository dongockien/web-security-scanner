package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"

	"github.com/google/uuid"
	_ "github.com/lib/pq"
)

type VulnInstance struct {
	URL string `json:"url"`
}

type GroupedVuln struct {
	Type      string         `json:"type"`
	Instances []VulnInstance `json:"instances"`
}

type APIResponse struct {
	Vulnerabilities []GroupedVuln `json:"vulnerabilities"`
}

func main() {
	connStr := "postgres://root:secretpassword@127.0.0.1:5432/web_scanner_db?sslmode=disable"
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	var scanID uuid.UUID
	err = db.QueryRow("SELECT id FROM scans ORDER BY created_at DESC LIMIT 1").Scan(&scanID)
	if err != nil {
		log.Fatal("Không tìm thấy phiên quét nào:", err)
	}
	fmt.Printf("Trích xuất phiên quét: %s\n", scanID)

	rows, err := db.Query("SELECT url, category as type FROM vulnerabilities WHERE scan_id = $1", scanID)
	if err != nil {
		log.Fatal(err)
	}
	defer rows.Close()

	groups := make(map[string][]VulnInstance)
	for rows.Next() {
		var url, vType string
		if err := rows.Scan(&url, &vType); err != nil {
			log.Fatal(err)
		}
		groups[vType] = append(groups[vType], VulnInstance{URL: url})
	}

	var response APIResponse
	for vType, instances := range groups {
		response.Vulnerabilities = append(response.Vulnerabilities, GroupedVuln{
			Type:      vType,
			Instances: instances,
		})
	}

	data, _ := json.MarshalIndent(response, "", "  ")
	os.WriteFile("latest_results.json", data, 0644)
	fmt.Println("Đã tạo file latest_results.json thành công.")
}
