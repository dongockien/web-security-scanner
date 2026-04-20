package service

import (
	"context"
	"errors"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type ScanService interface {
	CreateScan(ctx context.Context, userID uuid.UUID, targetURL string, config string) (*domain.Scan, error)
	GetScanResult(ctx context.Context, userID uuid.UUID, id string) (*domain.Scan, []domain.Vulnerability, error)
	GetScans(ctx context.Context, userID uuid.UUID, page int, limit int) ([]domain.Scan, int, error)
	GetScanSummary(ctx context.Context, userID uuid.UUID, id string) (*domain.ScanSeveritySummary, error)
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

func (s *scanService) CreateScan(ctx context.Context, userID uuid.UUID, targetURL string, config string) (*domain.Scan, error) {
	scan := &domain.Scan{
		ID:        uuid.New(),
		UserID:    &userID,
		TargetURL: targetURL,
		Status:    domain.StatusPending,
		Config:    config,
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}

	// Đóng gói logic Push Kafka thành một hàm Task độc lập
	kafkaTask := func() error {
		event := domain.ScanJobEvent{
			ScanID:    scan.ID,
			TargetURL: scan.TargetURL,
			Config:    scan.Config,
			CreatedAt: scan.CreatedAt,
		}

		err := s.producer.PublishMessage("scan-jobs", event)
		if err != nil {
			logger.Log.Error("Lỗi khi đẩy message vào Kafka (Transaction sẽ bị Rollback)", zap.Error(err))
			return err
		}

		logger.Log.Info("Đã đẩy job vào Kafka thành công", zap.String("scan_id", scan.ID.String()))
		return nil
	}

	// Dùng hàm CreateWithTask (ở file scan_repo.go) để buộc DB và Kafka vào chung 1 Transaction
	if err := s.repo.CreateWithTask(ctx, scan, kafkaTask); err != nil {
		logger.Log.Error("Giao dịch tạo Scan thất bại (Đã Rollback)", zap.Error(err))
		return nil, err
	}

	return scan, nil
}

// 3 hàm chức năng
func (s *scanService) GetScanResult(ctx context.Context, userID uuid.UUID, id string) (*domain.Scan, []domain.Vulnerability, error) {
	scan, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return nil, nil, errors.New("Không tìm tháy phiên bản quét hoặc bạn không có quyền truy cập")
	}

	vulns, err := s.repo.GetVulnerabilities(ctx, id)
	if err != nil {
		return scan, nil, err
	}

	return scan, vulns, nil
}

func (s *scanService) GetScans(ctx context.Context, userID uuid.UUID, page int, limit int) ([]domain.Scan, int, error) {
	offset := (page - 1) * limit
	return s.repo.GetScans(ctx, userID.String(), limit, offset)
}
func (s *scanService) GetScanSummary(ctx context.Context, userID uuid.UUID, id string) (*domain.ScanSeveritySummary, error) {
	// BẢO MẬT: Bắt buộc gọi GetByID để kiểm tra quyền sở hữu trước khi cho phép thống kê
	_, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return nil, errors.New("không tìm thấy phiên quét hoặc bạn không có quyền truy cập")
	}
	return s.repo.GetScanSummaryReport(ctx, id)
}
