package orchestrator

import (
	"context"
	"fmt"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/port"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// ResultProcessor handles the persistence of vulnerabilities and event publishing.
type ResultProcessor interface {
	ProcessResults(ctx context.Context, scanID uuid.UUID, vulns []domain.Vulnerability) error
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

func (p *resultProcessor) ProcessResults(ctx context.Context, scanID uuid.UUID, vulns []domain.Vulnerability) error {
	var hasError error
	for _, v := range vulns {
		v.ScanID = scanID

		var err error
		// 3 retries for database persistence
		for attempt := 0; attempt < 3; attempt++ {
			err = p.repo.CreateVulnerability(ctx, &v)
			if err == nil {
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
			// Trigger event for Webhooks / SIEM / WebSockets
			event := domain.VulnerabilityEvent{
				ScanID:     scanID,
				Type:       v.Type,
				CWE:        v.CWE,
				Severity:   v.Severity,
				Confidence: v.Confidence,
				Context:    v.Context,
				URL:        v.URL,
				Parameter:  v.Parameter,
				Payload:    v.Payload,
				Evidence:   v.Evidence,
				Message:    func() string {
					if v.Parameter != "" {
						return fmt.Sprintf("Vulnerability detected in %s", v.Parameter)
					}
					return "Vulnerability detected in response"
				}(),
				Timestamp:  v.CreatedAt,
			}
			
			// Hủy liên kết trực tiếp với Kafka, gọi qua EventPublisher Interface
			if err := p.publisher.PublishVulnerabilityDetected(ctx, event); err != nil {
				p.l.Warn("Không thể phát sự kiện thời gian thực", zap.Error(err))
			}
		}
	}
	return hasError
}
