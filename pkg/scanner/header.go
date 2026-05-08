package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/httpclient"
	"github.com/dongockien/web-security-scanner/pkg/util"
	"github.com/google/uuid"
)

func CheckSecurityHeaders(ctx context.Context, ep domain.Endpoint, scanID uuid.UUID, cookies map[string]string, rule *HeaderRule) []domain.Vulnerability {
	var vulns []domain.Vulnerability
	client := httpclient.GlobalClient

	// [LAYER 1: ENDPOINT-AWARE REQUEST]
	u, err := url.Parse(ep.URL)
	if err != nil {
		return vulns
	}

	var body io.Reader
	if strings.ToUpper(ep.Method) != "GET" && ep.ParamData != nil {
		form := url.Values{}
		for k, v := range ep.ParamData {
			form.Set(k, v)
		}
		body = strings.NewReader(form.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, ep.Method, ep.URL, body)
	if err != nil {
		return vulns
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Content-Length", fmt.Sprintf("%d", len(fmt.Sprint(body)))) // Simplified for small form bodies
		// Wait, a better way for Content-Length
		bodyStr := ""
		if strings.ToUpper(ep.Method) != "GET" && ep.ParamData != nil {
			form := url.Values{}
			for k, v := range ep.ParamData { form.Set(k, v) }
			bodyStr = form.Encode()
			req.Header.Set("Content-Length", fmt.Sprintf("%d", len(bodyStr)))
		}
	}

	req.Header.Set("User-Agent", util.GetRandomUserAgent())
	req.Header.Set("Connection", "close")
	
	var cookieParts []string
	for k, v := range cookies {
		cookieParts = append(cookieParts, k+"="+v)
	}
	for k, v := range ep.Cookies {
		cookieParts = append(cookieParts, k+"="+v)
	}
	if len(cookieParts) > 0 {
		req.Header.Set("Cookie", strings.Join(cookieParts, "; "))
	}

	if len(ep.Params) > 0 || ep.ParamData != nil {
		q := u.Query()
		for k, v := range ep.ParamData {
			q.Set(k, v)
		}
		req.URL.RawQuery = q.Encode()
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
				Type:      rule.Type + "-" + strings.ToLower(headerName),
				CWE:       checkDetails.CWE,
				Severity:  rule.Severity,
				Confidence: 1.0,
				Context:    "Passive Header Check",
				URL:       ep.URL,
				Evidence:  fmt.Sprintf("Missing security header: %s. %s", headerName, checkDetails.Evidence),
				CreatedAt: time.Now(),
			})
		}
	}
	return vulns
}
