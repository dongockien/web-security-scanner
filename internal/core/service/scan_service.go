package service

import (
	"context"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type ScanService interface {
	CreateScan(ctx context.Context, targetURL string, config string) (*domain.Scan, error)

	GetScanResult(ctx context.Context, id string) (*domain.Scan, []domain.Vulnerability, error)
	GetScans(ctx context.Context, page int, limit int) ([]domain.Scan, int, error)
}

type scanService struct {
	repo     repository.ScanRepository
	producer kafka.Producer
}

func NewScanService(repo repository.ScanRepository, producer kafka.Producer) ScanService {
	return &scanService{
		repo:     repo,
		producer: producer,
	}
}

func (s *scanService) CreateScan(ctx context.Context, targetURL string, config string) (*domain.Scan, error) {
	scan := &domain.Scan{
		ID:        uuid.New(),
		TargetURL: targetURL,
		Status:    domain.StatusPending,
		Config:    config,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	if err := s.repo.Create(ctx, scan); err != nil {
		logger.Log.Error("Lỗi khi lưu scan vào DB", zap.Error(err))
		return nil, err
	}

	event := domain.ScanJobEvent{
		ScanID:    scan.ID,
		TargetURL: scan.TargetURL,
		Config:    scan.Config,
		CreatedAt: time.Now(),
	}

	if err := s.producer.PublishMessage("scan-jobs", event); err != nil {
		logger.Log.Error("Lỗi khi đẩy message vào Kafka", zap.Error(err))
		_ = s.repo.UpdateStatus(ctx, scan.ID.String(), domain.StatusFailed)
		return scan, err
	}

	logger.Log.Info("Đã đẩy job vào kafka thành công", zap.String("scan_id", scan.ID.String()))
	return scan, nil
}

func (s *scanService) GetScanResult(ctx context.Context, id string) (*domain.Scan, []domain.Vulnerability, error) {
	scan, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}

	vulns, err := s.repo.GetVulnerabilities(ctx, id)
	if err != nil {
		return scan, nil, err
	}

	return scan, vulns, nil
}

func (s *scanService) GetScans(ctx context.Context, page int, limit int) ([]domain.Scan, int, error) {
	offset := (page - 1) * limit
	return s.repo.GetScans(ctx, limit, offset)
}
