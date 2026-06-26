package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/port"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/dongockien/web-security-scanner/pkg/metrics"
	"github.com/google/uuid"
	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

// ResultProcessor handles the persistence of vulnerabilities and event publishing.
type ResultProcessor interface {
	ProcessResults(ctx context.Context, scanID uuid.UUID, vulns []domain.Vulnerability, generation int) error
}

type resultProcessor struct {
	repo      repository.ScanRepository
	publisher port.VulnerabilityEventPublisher
	l         *zap.Logger
}

func NewResultProcessor(repo repository.ScanRepository, publisher port.VulnerabilityEventPublisher) ResultProcessor {
	return &resultProcessor{
		repo:      repo,
		publisher: publisher,
		l:         logger.Log.With(zap.String("module", "result-processor")),
	}
}

func (p *resultProcessor) ProcessResults(ctx context.Context, scanID uuid.UUID, vulns []domain.Vulnerability, generation int) error {
	if len(vulns) == 0 {
		return nil
	}
	var actualVulns []domain.Vulnerability
	for _, v := range vulns {
		if v.Category == "SCAN-PROGRESS" || v.Category == "SYSTEM-STATUS" || v.Category == "INFO-LEAK" && v.Parameter == "N/A (Passive)" && strings.Contains(v.Evidence, "SCAN-PROGRESS") {
			continue // Vứt bỏ, không đưa vào mảng lưu DB
		}
		actualVulns = append(actualVulns, v)
	}

	// Nếu lọc xong mà không còn lỗi thật nào thì thoát luôn
	if len(actualVulns) == 0 {
		return nil
	}

	for i := range actualVulns {
		actualVulns[i].ScanID = scanID
	}

	var hasError error
	var err error

	for attempt := 0; attempt < 3; attempt++ {
		dbWriteTimer := prometheus.NewTimer(metrics.DBWriteDuration)
		err = p.repo.CreateVulnerabilities(ctx, actualVulns, generation)
		dbWriteTimer.ObserveDuration()
		if err == nil {
			break
		}

		if pqErr, ok := err.(*pq.Error); ok && pqErr.Code == "23505" {
			err = nil // Ignore error
			break
		}

		if ctx.Err() != nil {
			break
		}

		p.l.Warn("Thử lại lưu trữ lỗ hổng (Retry DB)", zap.Int("attempt", attempt+1), zap.Error(err))

		delay := time.Duration(200*(attempt+1)) * time.Millisecond
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			err = ctx.Err()
		}
	}

	if err != nil {
		p.l.Error("Lỗi lưu trữ lỗ hổng vào cơ sở dữ liệu", zap.Error(err), zap.String("scan_id", scanID.String()))
		hasError = err
	} else {
		for _, v := range vulns {
			event := domain.VulnerabilityEvent{
				ScanID:   scanID,
				Category: v.Category, Variant: v.Variant,
				CWE:        v.CWE,
				Severity:   v.Severity,
				Confidence: v.Confidence,
				Context:    v.Context,
				URL:        v.URL,
				Parameter:  v.Parameter,
				Payload:    v.Payload,
				Evidence:   v.Evidence,
				Message: func() string {
					if v.Parameter != "" {
						return fmt.Sprintf("Vulnerability detected in %s", v.Parameter)
					}
					return "Vulnerability detected in response"
				}(),
				Timestamp: v.CreatedAt,
			}

			if err := p.publisher.PublishVulnerabilityDetected(ctx, event); err != nil {
				p.l.Warn("Không thể phát sự kiện thời gian thực", zap.Error(err))
			}
		}
	}

	return hasError
}
