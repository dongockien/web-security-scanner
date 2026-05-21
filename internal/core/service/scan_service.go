package service

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/internal/core/repository"
	"github.com/dongockien/web-security-scanner/pkg/kafka"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

type ScanService interface {
	CreateScan(ctx context.Context, userID uuid.UUID, targetURL string, config string) (*domain.Scan, error)
	GetScanResult(ctx context.Context, userID uuid.UUID, id string) (*domain.Scan, []domain.Vulnerability, error)
	GetScans(ctx context.Context, userID uuid.UUID, page int, limit int, search string, status string) ([]domain.Scan, int, error)
	GetScanSummary(ctx context.Context, userID uuid.UUID, id string) (*domain.ScanSeveritySummary, error)
	CancelScan(ctx context.Context, userID uuid.UUID, id string) error
	PauseScan(ctx context.Context, userID uuid.UUID, id string) error
	ResumeScan(ctx context.Context, userID uuid.UUID, id string) error
	ReplayDeadTasks(ctx context.Context, userID uuid.UUID, id string) error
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
		var cfg domain.ScanConfig
		_ = json.Unmarshal([]byte(scan.Config), &cfg)
		event := domain.ScanJobEvent{
			ScanID:    scan.ID,
			TargetURL: scan.TargetURL,
			Config:    cfg,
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

func (s *scanService) GetScans(ctx context.Context, userID uuid.UUID, page int, limit int, search string, status string) ([]domain.Scan, int, error) {
	offset := (page - 1) * limit
	return s.repo.GetScans(ctx, userID.String(), limit, offset, search, status)
}
func (s *scanService) GetScanSummary(ctx context.Context, userID uuid.UUID, id string) (*domain.ScanSeveritySummary, error) {
	// BẢO MẬT: Bắt buộc gọi GetByID để kiểm tra quyền sở hữu trước khi cho phép thống kê
	_, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return nil, errors.New("không tìm thấy phiên quét hoặc bạn không có quyền truy cập")
	}
	return s.repo.GetScanSummaryReport(ctx, id)
}

func (s *scanService) CancelScan(ctx context.Context, userID uuid.UUID, id string) error {
	// Kiểm tra quyền sở hữu và sự tồn tại
	scan, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return errors.New("không tìm thấy phiên quét hoặc bị từ chối truy cập")
	}

	if scan.Status == domain.StatusCompleted || scan.Status == domain.StatusFailed || scan.Status == domain.StatusAborted {
		return errors.New("phiên quét hiện đã đi vào trạng thái kết thúc, không thể dừng lại")
	}

	// 1. Cập nhật Status thành Aborted trong DB
	err = s.repo.UpdateStatus(ctx, id, domain.StatusAborted)
	if err != nil {
		return errors.New("lỗi hệ thống khi cập nhật trạng thái huỷ")
	}

	// 2. Bắn tín hiệu Kill Switch lên Redis Pub/Sub ghim thẳng tới toàn cluster
	err = myredis.Client.Publish(ctx, "scan-control", "cancel:"+id).Err()
	if err != nil {
		logger.Log.Error("Service: Lỗi Publish Redis", zap.Error(err))
		// Vẫn bỏ qua lỗi này vì DB đã báo Aborted, Worker sẽ không retry bản ghi đó nữa
	}

	logger.Log.Warn("Gateway: Đã phát lệnh KILL SWITCH qua Redis", zap.String("scan_id", id))
	return nil
}

func (s *scanService) PauseScan(ctx context.Context, userID uuid.UUID, id string) error {
	// 1. Kiểm tra quyền sở hữu
	scan, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return errors.New("không tìm thấy phiên quét hoặc bị từ chối truy cập")
	}

	if scan.Status != domain.StatusInProgress {
		return errors.New("chỉ có thể tạm dừng phiên quét đang chạy")
	}

	// 2. Chốt trạng thái PAUSED trong DB trước
	err = s.repo.UpdateStatus(ctx, id, domain.StatusPaused)
	if err != nil {
		return errors.New("lỗi cập nhật trạng thái tạm dừng trong DB")
	}

	// 3. Bắn tín hiệu dừng (Cancel) tới Worker cluster
	err = myredis.Client.Publish(ctx, "scan-control", "cancel:"+id).Err()
	if err != nil {
		logger.Log.Error("Service: Lỗi Publish Pause signal tới Redis", zap.Error(err))
	}

	logger.Log.Warn("Gateway: Đã phát lệnh PAUSE qua Redis", zap.String("scan_id", id))
	return nil
}

func (s *scanService) ResumeScan(ctx context.Context, userID uuid.UUID, id string) error {
	// 1. Kiểm tra quyền sở hữu
	scan, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return errors.New("không tìm thấy phiên quét hoặc bị từ chối truy cập")
	}

	if scan.Status != domain.StatusPaused && scan.Status != domain.StatusFailed {
		return errors.New("chỉ có thể khôi phục phiên quét đang tạm dừng hoặc thất bại")
	}

	// 2. Cập nhật trạng thái về Pending (Để API/UI hiển thị chờ đợi)
	err = s.repo.UpdateStatus(ctx, id, domain.StatusPending)
	if err != nil {
		return errors.New("lỗi cập nhật trạng thái Resume")
	}

	// 3. Tái nạp Job vào Kafka để Worker hốt lại
	var cfg domain.ScanConfig
	_ = json.Unmarshal([]byte(scan.Config), &cfg)
	event := domain.ScanJobEvent{
		ScanID:    scan.ID,
		TargetURL: scan.TargetURL,
		Config:    cfg,
		CreatedAt: time.Now(), // Reset thời gian gửi để Kafka ưu tiên xử lý
	}

	err = s.producer.PublishMessage("scan-jobs", event)
	if err != nil {
		return errors.New("lỗi hệ thống khi đẩy lại Job vào hàng đợi")
	}

	logger.Log.Info("Gateway: Đã phát lệnh RESUME thành công qua Kafka", zap.String("scan_id", id))
	return nil
}

func (s *scanService) ReplayDeadTasks(ctx context.Context, userID uuid.UUID, id string) error {
	scan, err := s.repo.GetByID(ctx, id, userID.String())
	if err != nil {
		return errors.New("phiên quét không tồn tại hoặc không có quyền truy cập")
	}

	if scan.Status != domain.StatusFailed && scan.Status != domain.StatusCompleted && scan.Status != domain.StatusAborted {
		return errors.New("chỉ có thể replay tác vụ thất bại cho các phiên quét đã kết thúc hoặc thất bại")
	}

	return s.repo.ReplayDeadTasksForScan(ctx, id)
}
