package scanner

import (
	"context"
	"net/http"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
)

func CheckSecurityHeaders(ctx context.Context, targetURL string, scanID uuid.UUID, cookies map[string]string, rule *HeaderRule) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	// client := &http.Client{Timeout: 10 * time.Second}
	client := httpclient.GlobalClient

	req, err := http.NewRequestWithContext(ctx, "GET", targetURL, nil)
	if err != nil {
		return vulns
	}

	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	for k, v := range cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}

	resp, err := client.Do(req)
	if err != nil {
		return vulns
	}
	defer resp.Body.Close()

	for headerName, checkDetails := range rule.Checks {
		if resp.Header.Get(headerName) == "" {
			vulns = append(vulns, domain.Vulnerability{
				ID:        uuid.New(),
				ScanID:    scanID,
				Type:      rule.Type,
				CWE:       checkDetails.CWE,
				Severity:  rule.Severity,
				URL:       targetURL,
				Evidence:  checkDetails.Evidence,
				CreatedAt: time.Now(),
			})
		}
	}
	return vulns
}
