package scanner

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
)

func CheckXSS(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *ScanRule) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

	fuzzTargets := url.Values{}

	for k, v := range u.Query() {
		fuzzTargets[k] = v
	}
	for _, paramName := range ep.Params {
		if _, exists := fuzzTargets[paramName]; !exists {
			if strings.ToLower(paramName) == "submit" {
				fuzzTargets.Set(paramName, "Submit")
			} else {
				fuzzTargets.Set(paramName, "1")
			}
		}
	}
	if len(fuzzTargets) == 0 && rule.FuzzParams != nil {
		for k, v := range rule.FuzzParams {
			fuzzTargets.Set(k, v)
		}
	}

	client := &http.Client{Timeout: 10 * time.Second}

	for paramName, paramValues := range fuzzTargets {
		if len(paramValues) == 0 {
			continue
		}
		originalValue := paramValues[0]

		for _, payload := range rule.Payloads {
			currentFuzz := url.Values{}
			for k, v := range fuzzTargets {
				currentFuzz[k] = v
			}

			currentFuzz.Set(paramName, originalValue+payload)

			var req *http.Request
			if strings.ToUpper(ep.Method) == "POST" {
				req, err = http.NewRequestWithContext(ctx, "POST", ep.URL, strings.NewReader(currentFuzz.Encode()))
				if err == nil {
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
			} else {
				u.RawQuery = currentFuzz.Encode()
				req, err = http.NewRequestWithContext(ctx, "GET", u.String(), nil)
			}

			if err != nil {
				continue
			}

			req.Header.Set("User-Agent", util.GetRandomUserAgent())
			for k, v := range cookies {
				req.AddCookie(&http.Cookie{Name: k, Value: v})
			}

			resp, err := client.Do(req)
			if err != nil {
				continue
			}

			bodyBytes, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				continue
			}

			if strings.Contains(string(bodyBytes), payload) {
				vulns = append(vulns, domain.Vulnerability{
					ID:        uuid.New(),
					ScanID:    scanID,
					Type:      rule.Type,
					CWE:       rule.CWE,
					Severity:  rule.Severity,
					URL:       ep.URL,
					Parameter: paramName,
					Payload:   payload,
					Evidence:  "Method: " + strings.ToUpper(ep.Method) + " | Phản xạ HTML nguyên bản",
					CreatedAt: time.Now(),
				})
				break
			}
		}
	}
	return vulns
}
