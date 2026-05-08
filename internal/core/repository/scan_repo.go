package repository

import (
	"context"
	"strings"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
	"go.uber.org/zap"
)

type ScanRepository interface {
	Create(ctx context.Context, scan *domain.Scan) error
	CreateWithTask(ctx context.Context, scan *domain.Scan, task func() error) error
	GetByID(ctx context.Context, id string, userID string) (*domain.Scan, error) // THÊM userID
	UpdateStatus(ctx context.Context, id string, status domain.ScanStatus) error
	GetScans(ctx context.Context, userID string, limit int, offset int, search string, status string) ([]domain.Scan, int, error) // THÊM search, status
	UpdateScanSummary(ctx context.Context, id string, totalURLs int, totalVulns int) error
	GetStatus(ctx context.Context, id string) (domain.ScanStatus, error)

	CreateVulnerability(ctx context.Context, vuln *domain.Vulnerability) error
	GetVulnerabilities(ctx context.Context, scanID string) ([]domain.Vulnerability, error)
	GetScanSummaryReport(ctx context.Context, scanID string) (*domain.ScanSeveritySummary, error)
}

type scanRepository struct {
	db *sqlx.DB
}

func NewScanRepository(db *sqlx.DB) ScanRepository {
	return &scanRepository{db: db}
}

func (r *scanRepository) Create(ctx context.Context, scan *domain.Scan) error {
	query := `
		INSERT INTO scans (id, user_id, target_url, status, config, created_at, updated_at)
		VALUES (:id, :user_id, :target_url, :status, :config, :created_at, :updated_at)
	`
	_, err := r.db.NamedExecContext(ctx, query, scan)
	return err
}

func (r *scanRepository) CreateWithTask(ctx context.Context, scan *domain.Scan, task func() error) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}

	query := `
		INSERT INTO scans (id, user_id, target_url, status, config, created_at, updated_at)
		VALUES (:id, :user_id, :target_url, :status, :config, :created_at, :updated_at)
	`

	_, err = tx.NamedExecContext(ctx, query, scan)
	if err != nil {
		tx.Rollback()
		return err
	}

	if err := task(); err != nil {
		tx.Rollback()
		return err
	}

	return tx.Commit()
}

func (r *scanRepository) GetByID(ctx context.Context, id string, userID string) (*domain.Scan, error) {
	var scan domain.Scan
	query := `SELECT * FROM scans WHERE id = $1 AND user_id = $2`
	err := r.db.GetContext(ctx, &scan, query, id, userID)
	if err != nil {
		return nil, err
	}
	return &scan, nil
}

func (r *scanRepository) UpdateStatus(ctx context.Context, id string, status domain.ScanStatus) error {
	query := `UPDATE scans SET status = $1, updated_at = NOW() WHERE id = $2`
	_, err := r.db.ExecContext(ctx, query, status, id)
	return err
}

func (r *scanRepository) GetStatus(ctx context.Context, id string) (domain.ScanStatus, error) {
	var status domain.ScanStatus
	query := `SELECT status FROM scans WHERE id = $1`
	err := r.db.GetContext(ctx, &status, query, id)
	return status, err
}

func (r *scanRepository) UpdateScanSummary(ctx context.Context, id string, totalURLs int, totalVulns int) error {
	query := `
		UPDATE scans 
		SET total_urls_crawled = $1, total_vulnerabilities = $2, updated_at = NOW() 
		WHERE id = $3
	`
	_, err := r.db.ExecContext(ctx, query, totalURLs, totalVulns, id)
	return err
}
func (r *scanRepository) CreateVulnerability(ctx context.Context, vuln *domain.Vulnerability) error {
	query := `
		INSERT INTO vulnerabilities (id, scan_id, type, cwe, severity, confidence, context, url, parameter, payload, evidence, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
	`
	_, err := r.db.ExecContext(ctx, query,
		vuln.ID,
		vuln.ScanID,
		vuln.Type,
		vuln.CWE,
		vuln.Severity,
		vuln.Confidence, // MỚI
		vuln.Context,    // MỚI
		vuln.URL,
		vuln.Parameter,
		vuln.Payload,
		vuln.Evidence,
		vuln.CreatedAt,
	)
	// Thêm log để theo dõi việc lưu DB
	if err != nil {
		// Chỉ log Error nếu không phải là lỗi trùng lặp (23505)
		if pqErr, ok := err.(*pq.Error); !ok || pqErr.Code != "23505" {
			logger.Log.Error("Repo: Lỗi Insert lỗ hổng vào DB", zap.Error(err), zap.String("scan_id", vuln.ScanID.String()))
		}
	} else {
		// Nếu muốn cực kỳ chắc chắn, có thể mở dòng log Debug này (tùy chọn)
		// logger.Log.Debug("Repo: Insert thành công", zap.String("scan_id", vuln.ScanID.String()), zap.String("type", vuln.Type))
	}
	return err
}
func (r *scanRepository) GetVulnerabilities(ctx context.Context, scanID string) ([]domain.Vulnerability, error) {
	var vulns []domain.Vulnerability
	query := `SELECT * FROM vulnerabilities WHERE scan_id = $1 ORDER BY created_at DESC`
	logger.Log.Debug("Repo: Đang thực thi Query GetVulnerabilities", zap.String("scan_id", scanID), zap.String("query", query))
	err := r.db.SelectContext(ctx, &vulns, query, scanID)
	if err != nil {
		logger.Log.Error("Repo: Lỗi Query lỗ hổng", zap.Error(err), zap.String("scan_id", scanID))
	} else {
		logger.Log.Info("Repo: Đã lấy được lỗ hổng từ DB", zap.Int("count", len(vulns)), zap.String("scan_id", scanID))
	}
	return vulns, err
}
func (r *scanRepository) GetScans(ctx context.Context, userID string, limit int, offset int, search string, status string) ([]domain.Scan, int, error) {
	var scans []domain.Scan
	var total int

	// 1. Xây dựng điều kiện WHERE với dấu '?'
	where := "WHERE user_id = ?"
	args := []interface{}{userID}

	if search != "" {
		where += " AND (target_url ILIKE ? OR id::text ILIKE ?)"
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern)
	}

	if status != "" && status != "all" {
		where += " AND status = ?"
		args = append(args, status)
	}

	// 2. Tính TOTAL (Sử dụng Rebind để chuyển '?' thành '$n')
	countQuery := r.db.Rebind("SELECT COUNT(*) FROM scans " + where)
	err := r.db.GetContext(ctx, &total, countQuery, args...)
	if err != nil {
		logger.Log.Error("Repo: Lỗi Count Scans", zap.Error(err), zap.String("query", countQuery))
		return nil, 0, err
	}

	// 3. Lấy DATA (Sử dụng Rebind cho LIMIT và OFFSET)
	dataQuery := r.db.Rebind("SELECT * FROM scans " + where + " ORDER BY created_at DESC LIMIT ? OFFSET ?")
	dataArgs := append(args, limit, offset)

	err = r.db.SelectContext(ctx, &scans, dataQuery, dataArgs...)
	if err != nil {
		logger.Log.Error("Repo: Lỗi Select Scans", zap.Error(err), zap.String("query", dataQuery))
		return nil, 0, err
	}

	return scans, total, nil
}
func (r *scanRepository) GetScanSummaryReport(ctx context.Context, scanID string) (*domain.ScanSeveritySummary, error) {
	query := `SELECT severity, COUNT(*) FROM vulnerabilities WHERE scan_id = $1 GROUP BY severity`
	logger.Log.Debug("Repo: Đang thực thi Query GetScanSummaryReport", zap.String("scan_id", scanID))
	rows, err := r.db.QueryContext(ctx, query, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	summary := &domain.ScanSeveritySummary{}
	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, err
		}
		summary.Total += count
		severityLower := strings.ToLower(severity)
		logger.Log.Debug("Repo: Đang map severity", zap.String("original", severity), zap.String("lowered", severityLower), zap.Int("count", count))
		switch severityLower {
		case "critical":
			summary.Critical = count
		case "high":
			summary.High = count
		case "medium":
			summary.Medium = count
		case "low":
			summary.Low = count
		case "info":
			summary.Info = count
		default:
			// Tùy chọn: Log ra nếu có severity lạ lọt vào DB
			logger.Log.Warn("Phát hiện mức độ lỗi không xác định", zap.String("severity", severity))

		}
	}
	logger.Log.Info("Repo: Hoàn thành Summary Report", zap.Int("total_vulns", summary.Total))
	return summary, nil
}
