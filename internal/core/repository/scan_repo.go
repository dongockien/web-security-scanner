package repository

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/dongockien/web-security-scanner/pkg/logger"
	myredis "github.com/dongockien/web-security-scanner/pkg/redis"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
	"github.com/redis/go-redis/v9"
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

	CreateVulnerability(ctx context.Context, vuln *domain.Vulnerability, generation int) error
	CreateVulnerabilities(ctx context.Context, vulns []domain.Vulnerability, generation int) error
	GetVulnerabilities(ctx context.Context, scanID string) ([]domain.Vulnerability, error)
	GetScanSummaryReport(ctx context.Context, scanID string) (*domain.ScanSeveritySummary, error)
	CreateTaskWithOutbox(ctx context.Context, task *domain.ScanTask, event *domain.OutboxEvent) error
	CreateTaskAtomicWithDedupe(ctx context.Context, taskKey string, task *domain.ScanTask, event *domain.OutboxEvent) (bool, error)
	CreateScanWithTasksAtomic(ctx context.Context, scanID string, tasks []*domain.ScanTask, events []*domain.OutboxEvent, totalTasks int, generation int) error
	ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error)
	UpdateTaskStatus(ctx context.Context, id string, workerID string, leaseVersion int64, status string, errMsg *string, generation int) (string, error)
	TouchTaskHeartbeat(ctx context.Context, id string, workerID string, leaseVersion int64) error
	ResetZombieTasks(ctx context.Context, staleThresholdSeconds int) ([]domain.ScanTask, error)
	RequeueScheduledTasks(ctx context.Context, limit int, queueWaitMinutes int) ([]domain.ScanTask, error)
	CleanupOldOutboxEvents(ctx context.Context, days int) error
	ReplayDeadTasksForScan(ctx context.Context, scanID string) error
	FetchPendingOutboxEvents(ctx context.Context, limit int) ([]domain.OutboxEvent, error)
	MarkOutboxEventPublished(ctx context.Context, eventID string) error
	MarkOutboxEventFailed(ctx context.Context, eventID string) error
	MarkOutboxEventDead(ctx context.Context, eventID string, reason string) error
	ResetZombieOutboxEvents(ctx context.Context, timeoutMinutes int) (int64, error)
	GetTask(ctx context.Context, id string) (*domain.ScanTask, error)
	CleanupStaleScans(ctx context.Context) error
	GetScanByID(ctx context.Context, id string) (*domain.Scan, error)
	GetScanVulnerabilitiesCount(ctx context.Context, scanID string) (int, error)
	GetScanProgressAggregated(ctx context.Context, scanID string) (*domain.ScanProgress, error)
	TouchScan(ctx context.Context, scanID string) error
	CheckAndFinalizeScan(ctx context.Context, scanID string) (bool, error)
	MarkFailedIfBootstrapTimeout(ctx context.Context, scanID string) (bool, error)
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
	// 1. Get current status to enforce state machine transition
	currentStatus, err := r.GetStatus(ctx, id)
	if err != nil {
		return err
	}

	if !domain.CanTransition(currentStatus, status) {
		return fmt.Errorf("invalid state transition from %s to %s for scan %s", currentStatus, status, id)
	}

	query := `UPDATE scans SET status = $1, updated_at = NOW() WHERE id = $2 AND status = $3`
	res, err := r.db.ExecContext(ctx, query, status, id, currentStatus)
	if err != nil {
		return err
	}

	rows, _ := res.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("concurrent state modification detected for scan %s", id)
	}
	return nil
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

func (r *scanRepository) CreateVulnerability(ctx context.Context, vuln *domain.Vulnerability, generation int) error {
	if vuln.Category == "SCAN-PROGRESS" || vuln.Category == "SYSTEM-STATUS" {
		return nil
	}
	query := `
		INSERT INTO vulnerabilities (id, scan_id, category, variant, cwe, severity, confidence, context, url, parameter, payload, evidence, created_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
		WHERE (SELECT generation FROM scans WHERE id = $2) = $14
		ON CONFLICT (scan_id, url, parameter, category, variant) DO NOTHING
	`
	res, err := r.db.ExecContext(ctx, query,
		vuln.ID,
		vuln.ScanID,
		vuln.Category,
		vuln.Variant,
		vuln.CWE,
		vuln.Severity,
		vuln.Confidence, // Mới
		vuln.Context,    // Mới
		vuln.URL,
		vuln.Parameter,
		vuln.Payload,
		vuln.Evidence,
		vuln.CreatedAt,
		generation,
	)
	if err == nil {
		rows, _ := res.RowsAffected()
		if rows == 0 {
			// Có thể là Fencing bị từ chối, hoặc do ON CONFLICT DO NOTHING (trùng lặp lỗ hổng)
			var currentGen int
			errGen := r.db.QueryRowContext(ctx, "SELECT generation FROM scans WHERE id = $1", vuln.ScanID).Scan(&currentGen)
			if errGen == nil && currentGen != generation {
				return fmt.Errorf("fencing error: generation mismatch")
			}
			// Nếu generation vẫn đúng, nghĩa là rows == 0 do trùng lỗ hổng -> Không phải lỗi
			return nil
		}
	}
	// Thêm log để theo dõi việc lưu DB
	if err != nil {
		// Chỉ log Error nếu không phải là lỗi trùng lặp (23505)
		if pqErr, ok := err.(*pq.Error); !ok || pqErr.Code != "23505" {
			logger.Log.Error("Repo: Lỗi Insert lỗ hổng vào DB", zap.Error(err), zap.String("scan_id", vuln.ScanID.String()))
		}
	} else {
		// Nếu muốn cực kỳ chắc chắn, có thể mở dòng log Debug này (tùy chọn)
		logger.Log.Debug("Repo: Insert thành công", zap.String("scan_id", vuln.ScanID.String()), zap.String("category", string(vuln.Category)))
	}
	return err
}

func (r *scanRepository) CreateVulnerabilities(ctx context.Context, vulns []domain.Vulnerability, generation int) error {
	if len(vulns) == 0 {
		return nil
	}
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	query := `
		INSERT INTO vulnerabilities (id, scan_id, category, variant, cwe, severity, confidence, context, url, parameter, payload, evidence, created_at)
		SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
		WHERE (SELECT generation FROM scans WHERE id = $2) = $14
		ON CONFLICT (scan_id, url, parameter, category, variant) DO NOTHING
	`
	stmt, err := tx.PrepareContext(ctx, query)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, vuln := range vulns {
		// [BẢN VÁ]: KHÔNG LƯU các tin nhắn hệ thống (Progress) vào bảng Lỗ hổng
		if vuln.Category == "SCAN-PROGRESS" || vuln.Category == "SYSTEM-STATUS" {
			continue
		}

		_, err := stmt.ExecContext(ctx, vuln.ID, vuln.ScanID, vuln.Category, vuln.Variant, vuln.CWE, vuln.Severity, vuln.Confidence, vuln.Context, vuln.URL, vuln.Parameter, vuln.Payload, vuln.Evidence, vuln.CreatedAt, generation)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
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
	query := `SELECT severity, COUNT(*) FROM vulnerabilities WHERE scan_id = $1 AND category NOT IN ('SCAN-PROGRESS', 'SYSTEM-STATUS') GROUP BY severity`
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

// ---------------- IMPLEMENTATION FOR TASKS & OUTBOX ---------------- //

func (r *scanRepository) CreateTaskWithOutbox(ctx context.Context, task *domain.ScanTask, event *domain.OutboxEvent) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	taskQuery := `INSERT INTO scan_tasks (id, scan_id, task_key, url, method, params, headers, endpoint_hash, status, retry_count, max_retries, original_payload, payload_version, created_at, updated_at) VALUES (:id, :scan_id, :task_key, :url, :method, :params, :headers, :endpoint_hash, :status, :retry_count, :max_retries, :original_payload, :payload_version, :created_at, :updated_at)`
	if _, err := tx.NamedExecContext(ctx, taskQuery, task); err != nil {
		return err
	}

	outboxQuery := `INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at) VALUES (:id, :topic, :key, :payload, 'pending', 0, NOW(), NOW())`
	if _, err := tx.NamedExecContext(ctx, outboxQuery, event); err != nil {
		return err
	}

	return tx.Commit()
}

func (r *scanRepository) CreateScanWithTasksAtomic(ctx context.Context, scanID string, tasks []*domain.ScanTask, events []*domain.OutboxEvent, totalTasks int, generation int) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// 1. Update Scan to RUNNING, set total_tasks and generation
	scanQuery := `UPDATE scans SET status = 'running', total_tasks = $1, generation = $2, updated_at = NOW() WHERE id = $3 AND status = 'pending'`
	res, err := tx.ExecContext(ctx, scanQuery, totalTasks, generation, scanID)
	if err != nil {
		return err
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if rowsAffected == 0 {
		return fmt.Errorf("scan not found or not in pending state")
	}

	taskQuery := `INSERT INTO scan_tasks (id, scan_id, task_key, url, method, params, headers, endpoint_hash, workload_type, parent_task_id, status, generation, retry_count, max_retries, original_payload, payload_version, created_at, updated_at) VALUES (:id, :scan_id, :task_key, :url, :method, :params, :headers, :endpoint_hash, :workload_type, :parent_task_id, :status, :generation, :retry_count, :max_retries, :original_payload, :payload_version, :created_at, :updated_at) ON CONFLICT (task_key) DO UPDATE SET generation = EXCLUDED.generation`

	// Batch insert tasks
	for _, task := range tasks {
		if _, err := tx.NamedExecContext(ctx, taskQuery, task); err != nil {
			return err
		}
	}

	outboxQuery := `INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at) VALUES (:id, :topic, :key, :payload, 'pending', 0, NOW(), NOW())`

	for _, event := range events {
		if _, err := tx.NamedExecContext(ctx, outboxQuery, event); err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (r *scanRepository) CreateTaskAtomicWithDedupe(ctx context.Context, taskKey string, task *domain.ScanTask, event *domain.OutboxEvent) (bool, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	taskQuery := `INSERT INTO scan_tasks (id, scan_id, task_key, url, method, params, headers, endpoint_hash, workload_type, parent_task_id, status, generation, retry_count, max_retries, original_payload, payload_version, created_at, updated_at) VALUES (:id, :scan_id, :task_key, :url, :method, :params, :headers, :endpoint_hash, :workload_type, :parent_task_id, :status, :generation, :retry_count, :max_retries, :original_payload, :payload_version, :created_at, :updated_at) ON CONFLICT (task_key) DO NOTHING`
	res, err := tx.NamedExecContext(ctx, taskQuery, task)
	if err != nil {
		return false, err
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if rowsAffected == 0 {
		return false, nil
	}

	if event != nil {
		outboxQuery := `INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at) VALUES (:id, :topic, :key, :payload, 'pending', 0, NOW(), NOW())`
		if _, err := tx.NamedExecContext(ctx, outboxQuery, event); err != nil {
			return false, err
		}
	}

	return true, tx.Commit()
}

func (r *scanRepository) ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, domain.ClaimNotFound, err
	}
	defer tx.Rollback()

	var task domain.ScanTask
	// [BẢN VÁ]: Cho phép claim cả 'pending' task.
	// Do Kafka có thể deliver message nhanh hơn tốc độ Outbox Relay Worker cập nhật DB sang 'dispatched',
	// dẫn đến Race Condition: Kafka gọi ClaimTask khi DB vẫn đang là 'pending'.
	// Thêm 'pending' vào đây sẽ giải quyết triệt để lỗi mất task im lặng.
	query := `SELECT * FROM scan_tasks WHERE id = $1 AND status IN ('pending', 'dispatched', 'retrying') FOR UPDATE SKIP LOCKED`
	err = tx.GetContext(ctx, &task, query, taskID)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			var status string
			errCheck := r.db.GetContext(ctx, &status, `SELECT status FROM scan_tasks WHERE id = $1`, taskID)
			if errCheck != nil {
				return nil, domain.ClaimNotFound, nil
			}
			return nil, domain.ClaimAlreadyOwned, nil
		}
		return nil, domain.ClaimNotFound, err
	}

	// [ADMISSION CONTROL] Check concurrent workload limit per Scan
	limitKey := fmt.Sprintf("limit:scan:%s:workload:%s", task.ScanID, task.WorkloadType)

	// Limit threshold (should be configurable, using static values for now)
	var maxConcurrent int64 = 100
	if task.WorkloadType == string(domain.ActiveFastWorkload) {
		maxConcurrent = 60
	} else if task.WorkloadType == string(domain.ActiveSlowWorkload) {
		maxConcurrent = 6
	}

	current, _ := myredis.Client.Get(ctx, limitKey).Int64()
	if current >= maxConcurrent {
		return &task, domain.ClaimLimitExceeded, nil
	}

	// Increment and set TTL if not exists
	pipe := myredis.Client.Pipeline()
	pipe.Incr(ctx, limitKey)
	pipe.Expire(ctx, limitKey, 5*time.Minute) // Fallback TTL
	_, _ = pipe.Exec(ctx)

	// Update task status
	updateQuery := `UPDATE scan_tasks SET assigned_worker = $2, lease_version = lease_version + 1, attempt_no = attempt_no + 1, heartbeat_at = NOW(), updated_at = NOW(), started_at = COALESCE(started_at, NOW()), status = 'leased' WHERE id = $1 RETURNING *`
	err = tx.QueryRowxContext(ctx, updateQuery, taskID, workerID).StructScan(&task)
	if err != nil {
		// Rollback Redis increment
		myredis.Client.Decr(ctx, limitKey)
		return nil, domain.ClaimNotFound, err
	}

	return &task, domain.ClaimAcquired, tx.Commit()
}

func (r *scanRepository) UpdateTaskStatus(ctx context.Context, id string, workerID string, leaseVersion int64, status string, errMsg *string, generation int) (string, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	var newStatus string
	var scanID string

	if status == "failed" {
		query := `
			UPDATE scan_tasks 
			SET 
				status = CASE 
					WHEN retry_count < max_retries THEN 'retrying'
					ELSE 'dead'
				END,
				next_retry_at = CASE
					WHEN retry_count < max_retries THEN NOW() + (POWER(2, retry_count) * INTERVAL '1 second') + (random() * 10 * INTERVAL '1 second')
					ELSE NULL
				END,
				retry_count = CASE
					WHEN retry_count < max_retries THEN retry_count + 1
					ELSE retry_count
				END,
				error_message = $4, 
				updated_at = NOW(), 
				finished_at = CASE WHEN retry_count >= max_retries THEN NOW() ELSE NULL END
			WHERE id = $1 AND assigned_worker = $2 AND lease_version = $5 AND status NOT IN ('completed', 'dead', 'done', 'failed_permanent')
			RETURNING status, scan_id`

		err := tx.QueryRowContext(ctx, query, id, workerID, status, errMsg, leaseVersion).Scan(&newStatus, &scanID)
		if err != nil {
			return "", fmt.Errorf("UpdateTaskStatus failed or rejected by fencing: %v", err)
		}

		if newStatus == "dead" || newStatus == "failed_permanent" {
			_, _ = tx.ExecContext(ctx, "UPDATE scans SET completed_tasks = completed_tasks + 1 WHERE id = $1", scanID)
		}
	} else {
		query := `UPDATE scan_tasks SET status = $3, error_message = $4, updated_at = NOW(), finished_at = NOW() 
			WHERE id = $1 AND assigned_worker = $2 AND lease_version = $5 AND status NOT IN ('completed', 'dead', 'done', 'failed_permanent')
			RETURNING status, scan_id`
		err := tx.QueryRowContext(ctx, query, id, workerID, status, errMsg, leaseVersion).Scan(&newStatus, &scanID)
		if err != nil {
			return "", fmt.Errorf("UpdateTaskStatus failed or rejected by fencing: %v", err)
		}

		if newStatus == "completed" || newStatus == "done" {
			_, _ = tx.ExecContext(ctx, "UPDATE scans SET completed_tasks = completed_tasks + 1 WHERE id = $1", scanID)
		}
	}

	if err := tx.Commit(); err != nil {
		return "", err
	}

	// Emit dirty signal and progress update
	if newStatus == "completed" || newStatus == "dead" || newStatus == "done" || newStatus == "failed_permanent" {
		myredis.Client.SAdd(ctx, fmt.Sprintf("scan:%s:%s_tasks", scanID, newStatus), id)
		myredis.Client.Expire(ctx, fmt.Sprintf("scan:%s:%s_tasks", scanID, newStatus), 24*time.Hour)
	}

	// ZADD to dirty queue for Completion Controller
	myredis.Client.ZAdd(ctx, "scans:dirty", redis.Z{Score: float64(time.Now().UnixMilli()), Member: scanID})
	myredis.Client.Publish(ctx, "channel:scans:dirty", scanID)

	return newStatus, nil
}

func (r *scanRepository) TouchTaskHeartbeat(ctx context.Context, id string, workerID string, leaseVersion int64) error {
	query := `UPDATE scan_tasks SET heartbeat_at = NOW(), updated_at = NOW() WHERE id = $1 AND assigned_worker = $2 AND lease_version = $3`
	res, err := r.db.ExecContext(ctx, query, id, workerID, leaseVersion)
	if err != nil {
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("fencing error: lease lost for task %s", id)
	}
	return nil
}

func (r *scanRepository) ResetZombieTasks(ctx context.Context, staleThresholdSeconds int) ([]domain.ScanTask, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	query := `
		UPDATE scan_tasks 
		SET 
			status = CASE 
				WHEN generation != (SELECT generation FROM scans WHERE id = scan_tasks.scan_id) THEN 'dead'
				WHEN retry_count < max_retries THEN 'retrying' 
				ELSE 'dead' 
			END, 
			next_retry_at = CASE 
				WHEN generation != (SELECT generation FROM scans WHERE id = scan_tasks.scan_id) THEN NULL
				WHEN retry_count < max_retries THEN NOW() + (POWER(2, retry_count) * INTERVAL '1 second') + (random() * 10 * INTERVAL '1 second') 
				ELSE NULL 
			END,
			retry_count = CASE WHEN retry_count < max_retries THEN retry_count + 1 ELSE retry_count END, 
			assigned_worker = NULL, 
			error_message = CASE 
				WHEN generation != (SELECT generation FROM scans WHERE id = scan_tasks.scan_id) THEN 'Stale task (generation mismatch)'
				ELSE 'Worker crashed (heartbeat timeout)'
			END, 
			updated_at = NOW() 
		WHERE status IN ('leased', 'processing') AND heartbeat_at < NOW() - ($1 * INTERVAL '1 second') 
		RETURNING *`
	var tasks []domain.ScanTask
	err = tx.SelectContext(ctx, &tasks, query, staleThresholdSeconds)
	if err != nil {
		return nil, err
	}

	return tasks, tx.Commit()
}

func (r *scanRepository) RequeueScheduledTasks(ctx context.Context, limit int, queueWaitMinutes int) ([]domain.ScanTask, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Đưa các task dispatched quá số lần quy định vào dead-letter
	// [BẢN VÁ]: BỎ giới hạn dead-letter cho các task 'dispatched' vì Admission Control (maxConcurrent = 20)
	// sẽ chủ động từ chối task khi quá tải. Nếu ta kill chúng ở đây, các task bị xếp hàng sẽ chết oan.
	// Các task này sẽ được Sweeper nhặt lại và tiếp tục xếp hàng.

	// Chọn các task đến hạn retry, khóa lại bằng SKIP LOCKED
	// Bổ sung: Chỉ Requeue các task có generation trùng với generation hiện tại của Scan (tránh requeue task cũ)
	query := `
		UPDATE scan_tasks 
		SET status = 'pending', updated_at = NOW() 
		WHERE id IN (
			SELECT id FROM scan_tasks 
			WHERE (
				(status = 'retrying' AND next_retry_at <= NOW())
				-- [CHUẨN DOANH NGHIỆP]: Parameterize Queue Wait Time thay vì hardcode
				OR (status IN ('dispatched', 'pending') AND updated_at < NOW() - ($2::int * INTERVAL '1 minute'))
			)
			  AND generation = (SELECT generation FROM scans WHERE id = scan_tasks.scan_id)
			  AND NOT EXISTS (
				SELECT 1 FROM outbox_events 
				WHERE key = scan_tasks.task_key 
				  AND status IN ('pending', 'processing')
			  )
			ORDER BY next_retry_at ASC NULLS LAST
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		RETURNING *`

	var tasks []domain.ScanTask
	err = tx.SelectContext(ctx, &tasks, query, limit, queueWaitMinutes)
	if err != nil {
		return nil, err
	}

	for _, task := range tasks {
		outboxEvent := &domain.OutboxEvent{
			ID:          uuid.New(),
			Topic:       "endpoint-jobs",
			Key:         task.TaskKey,
			Payload:     task.OriginalPayload,
			Status:      "pending",
			RetryCount:  0,
			CreatedAt:   time.Now(),
			NextRetryAt: time.Now(),
		}
		outboxQuery := `INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at) VALUES (:id, :topic, :key, :payload, :status, :retry_count, :created_at, :next_retry_at)`
		if _, err := tx.NamedExecContext(ctx, outboxQuery, outboxEvent); err != nil {
			return nil, err
		}
	}

	return tasks, tx.Commit()
}

func (r *scanRepository) CleanupOldOutboxEvents(ctx context.Context, days int) error {
	query := `DELETE FROM outbox_events WHERE status IN ('published', 'dead') AND updated_at < NOW() - ($1 * INTERVAL '1 day')`
	_, err := r.db.ExecContext(ctx, query, days)
	return err
}

func (r *scanRepository) ReplayDeadTasksForScan(ctx context.Context, scanID string) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	query := `UPDATE scan_tasks SET status = 'pending', retry_count = 0, assigned_worker = NULL, error_message = NULL, updated_at = NOW() WHERE scan_id = $1 AND status = 'failed' RETURNING *`
	var tasks []domain.ScanTask
	err = tx.SelectContext(ctx, &tasks, query, scanID)
	if err != nil {
		return err
	}

	for _, task := range tasks {
		outboxEvent := &domain.OutboxEvent{
			ID:          uuid.New(),
			Topic:       "endpoint-jobs",
			Key:         task.TaskKey,
			Payload:     task.OriginalPayload,
			Status:      "pending",
			RetryCount:  0,
			CreatedAt:   time.Now(),
			NextRetryAt: time.Now(),
		}
		outboxQuery := `INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at) VALUES (:id, :topic, :key, :payload, :status, :retry_count, :created_at, :next_retry_at)`
		if _, err := tx.NamedExecContext(ctx, outboxQuery, outboxEvent); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *scanRepository) FetchPendingOutboxEvents(ctx context.Context, limit int) ([]domain.OutboxEvent, error) {
	var events []domain.OutboxEvent
	query := `UPDATE outbox_events SET status = 'processing', updated_at = NOW() WHERE id IN (SELECT id FROM outbox_events WHERE status IN ('pending', 'failed') AND next_retry_at <= NOW() ORDER BY created_at ASC FOR UPDATE SKIP LOCKED LIMIT $1) RETURNING *`
	err := r.db.SelectContext(ctx, &events, query, limit)
	return events, err
}

func (r *scanRepository) MarkOutboxEventPublished(ctx context.Context, eventID string) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// 1. Mark outbox and get Task Key
	queryOutbox := `UPDATE outbox_events SET status = 'published', updated_at = NOW() WHERE id = $1 RETURNING key`
	var taskKey string
	err = tx.QueryRowContext(ctx, queryOutbox, eventID).Scan(&taskKey)
	if err != nil {
		return err // Outbox not found or failed
	}

	// 2. Mark task as dispatched and track delivery attempt
	queryTask := `
		UPDATE scan_tasks 
		SET status = 'dispatched', 
		    dispatched_at = NOW(), 
		    delivery_attempts = delivery_attempts + 1 
		WHERE task_key = $1 AND status = 'pending'
	`
	_, err = tx.ExecContext(ctx, queryTask, taskKey)
	if err != nil {
		return err // If this fails, the whole TX rolls back, preventing outbox published with pending task
	}

	return tx.Commit()
}

func (r *scanRepository) MarkOutboxEventFailed(ctx context.Context, eventID string) error {
	query := `UPDATE outbox_events SET status = 'failed', retry_count = retry_count + 1, next_retry_at = NOW() + (random() * POWER(2, retry_count) * INTERVAL '1 second'), updated_at = NOW() WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, eventID)
	return err
}

func (r *scanRepository) MarkOutboxEventDead(ctx context.Context, eventID string, reason string) error {
	query := `UPDATE outbox_events SET status = 'dead', error_message = $2, updated_at = NOW() WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, eventID, reason)
	return err
}

func (r *scanRepository) ResetZombieOutboxEvents(ctx context.Context, timeoutMinutes int) (int64, error) {
	query := `UPDATE outbox_events SET status = 'pending', updated_at = NOW() WHERE status = 'processing' AND updated_at < NOW() - ($1::int * INTERVAL '1 minute')`
	res, err := r.db.ExecContext(ctx, query, timeoutMinutes)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (r *scanRepository) GetTask(ctx context.Context, id string) (*domain.ScanTask, error) {
	var task domain.ScanTask
	query := `SELECT * FROM scan_tasks WHERE id = $1`
	err := r.db.GetContext(ctx, &task, query, id)
	if err != nil {
		return nil, err
	}
	return &task, nil
}

func (r *scanRepository) CleanupStaleScans(ctx context.Context) error {
	query := `UPDATE scans SET status = 'failed', error_message = 'Phiên quét bị dừng đột ngột do hệ thống khởi động lại' WHERE status IN ('running', 'pausing', 'canceling')`
	_, err := r.db.ExecContext(ctx, query)
	return err
}

func (r *scanRepository) GetScanByID(ctx context.Context, id string) (*domain.Scan, error) {
	var scan domain.Scan
	query := `SELECT * FROM scans WHERE id = $1`
	err := r.db.GetContext(ctx, &scan, query, id)
	if err != nil {
		return nil, err
	}
	return &scan, nil
}

func (r *scanRepository) GetScanVulnerabilitiesCount(ctx context.Context, scanID string) (int, error) {
	var count int
	query := `SELECT COUNT(*) FROM vulnerabilities WHERE scan_id = $1`
	err := r.db.GetContext(ctx, &count, query, scanID)
	return count, err
}

func (r *scanRepository) GetScanProgressAggregated(ctx context.Context, scanID string) (*domain.ScanProgress, error) {
	var progress domain.ScanProgress
	query := `SELECT COUNT(id) as total_tasks, SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_tasks, SUM(CASE WHEN status IN ('failed', 'dead') THEN 1 ELSE 0 END) as failed_tasks, SUM(CASE WHEN status IN ('pending', 'dispatched', 'retrying') THEN 1 ELSE 0 END) as pending_tasks, SUM(CASE WHEN status IN ('processing', 'leased') THEN 1 ELSE 0 END) as processing_tasks FROM scan_tasks WHERE scan_id = $1`
	err := r.db.GetContext(ctx, &progress, query, scanID)
	if err != nil {
		return nil, err
	}
	return &progress, nil
}

func (r *scanRepository) TouchScan(ctx context.Context, scanID string) error {
	query := `UPDATE scans SET updated_at = NOW() WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, scanID)
	return err
}

func (r *scanRepository) CheckAndFinalizeScan(ctx context.Context, scanID string) (bool, error) {
	// Kiểm tra nếu tất cả tasks của scanID đều ở trạng thái terminal (completed, failed, dead).
	// Trả về true (và set status='completed') nếu thành công, false nếu chưa xong.
	query := `
		UPDATE scans 
		SET status = 'completed', updated_at = NOW(), completed_at = NOW()
		WHERE id = $1 
		  AND status IN ('in_progress')
		  AND NOT EXISTS (
		      SELECT 1 FROM scan_tasks 
		      WHERE scan_id = $1 
		        AND generation = (SELECT generation FROM scans WHERE id = $1)
		        AND status NOT IN ('completed', 'failed', 'dead')
		  )
	`
	res, err := r.db.ExecContext(ctx, query, scanID)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows > 0, nil
}

func (r *scanRepository) MarkFailedIfBootstrapTimeout(ctx context.Context, scanID string) (bool, error) {
	query := `
		UPDATE scans 
		SET status = 'failed', updated_at = NOW() 
		WHERE id = $1 
		  AND total_tasks = 0 
		  AND NOW() > created_at + INTERVAL '5 minutes'
		  AND status NOT IN ('completed', 'failed', 'aborted', 'paused')
	`
	res, err := r.db.ExecContext(ctx, query, scanID)
	if err != nil {
		return false, err
	}
	rows, _ := res.RowsAffected()
	return rows > 0, nil
}
