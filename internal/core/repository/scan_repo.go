package repository

import (
	"context"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/jmoiron/sqlx"
)

type ScanRepository interface {
	Create(ctx context.Context, scan *domain.Scan) error
	GetByID(ctx context.Context, id string) (*domain.Scan, error)
	UpdateStatus(ctx context.Context, id string, status domain.ScanStatus) error
	GetScans(ctx context.Context, limit int, offset int) ([]domain.Scan, int, error)
	UpdateScanSummary(ctx context.Context, id string, totalURLs int, totalVulns int) error

	CreateVulnerability(ctx context.Context, vuln *domain.Vulnerability) error
	GetVulnerabilities(ctx context.Context, scanID string) ([]domain.Vulnerability, error)
}

type scanRepository struct {
	db *sqlx.DB
}

func NewScanRepository(db *sqlx.DB) ScanRepository {
	return &scanRepository{db: db}
}

func (r *scanRepository) Create(ctx context.Context, scan *domain.Scan) error {
	query := `
		INSERT INTO scans (id, target_url, status, config, created_at, updated_at)
		VALUES (:id, :target_url, :status, :config, :created_at, :updated_at)
	`
	_, err := r.db.NamedExecContext(ctx, query, scan)
	return err
}

func (r *scanRepository) GetByID(ctx context.Context, id string) (*domain.Scan, error) {
	var scan domain.Scan
	query := `SELECT * FROM scans WHERE id = $1`
	err := r.db.GetContext(ctx, &scan, query, id)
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
		INSERT INTO vulnerabilities (id, scan_id, type, severity, url, parameter, payload, evidence, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`
	_, err := r.db.ExecContext(ctx, query,
		vuln.ID,
		vuln.ScanID,
		vuln.Type,
		vuln.Severity,
		vuln.URL,
		vuln.Parameter,
		vuln.Payload,
		vuln.Evidence,
		vuln.CreatedAt,
	)
	return err
}
func (r *scanRepository) GetVulnerabilities(ctx context.Context, scanID string) ([]domain.Vulnerability, error) {
	var vulns []domain.Vulnerability
	query := `SELECT * FROM vulnerabilities WHERE scan_id = $1 ORDER BY created_at DESC`
	err := r.db.SelectContext(ctx, &vulns, query, scanID)
	return vulns, err
}
func (r *scanRepository) GetScans(ctx context.Context, limit int, offset int) ([]domain.Scan, int, error) {
	var scans []domain.Scan
	var total int

	countQuery := `SELECT COUNT(*) FROM scans`
	err := r.db.GetContext(ctx, &total, countQuery)
	if err != nil {
		return nil, 0, err
	}

	query := `SELECT * FROM scans ORDER BY created_at DESC LIMIT $1 OFFSET $2`
	err = r.db.SelectContext(ctx, &scans, query, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	return scans, total, nil
}
