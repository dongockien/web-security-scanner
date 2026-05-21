import re

with open('internal/core/repository/scan_repo.go', 'r', encoding='utf-8') as f:
    code = f.read()

# 1. Update the interface (carefully)
if 'ClaimTask(ctx context.Context, taskID string, workerID string) (domain.ClaimTaskResult, error)' not in code and 'ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error)' not in code:
    code = code.replace(
        'GetScanSummaryReport(ctx context.Context, scanID string) (*domain.ScanSeveritySummary, error)',
        '''GetScanSummaryReport(ctx context.Context, scanID string) (*domain.ScanSeveritySummary, error)
	CreateTaskWithOutbox(ctx context.Context, task *domain.ScanTask, event *domain.OutboxEvent) error
	CreateTaskAtomicWithDedupe(ctx context.Context, taskKey string, task *domain.ScanTask, event *domain.OutboxEvent) (bool, error)
	ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error)
	UpdateTaskStatus(ctx context.Context, id string, workerID string, leaseVersion int64, status string, errMsg *string) (string, error)
	TouchTaskHeartbeat(ctx context.Context, id string, workerID string, leaseVersion int64) error
	ResetZombieTasks(ctx context.Context, staleThresholdSeconds int) ([]domain.ScanTask, error)
	CleanupOldOutboxEvents(ctx context.Context, days int) error
	ReplayDeadTasksForScan(ctx context.Context, scanID string) error
	FetchPendingOutboxEvents(ctx context.Context, limit int) ([]domain.OutboxEvent, error)
	MarkOutboxEventPublished(ctx context.Context, eventID string) error
	MarkOutboxEventFailed(ctx context.Context, eventID string) error
	MarkOutboxEventDead(ctx context.Context, eventID string, reason string) error
	GetTask(ctx context.Context, id string) (*domain.ScanTask, error)
	CleanupStaleScans(ctx context.Context) error
	GetScanByID(ctx context.Context, id string) (*domain.Scan, error)
	GetScanVulnerabilitiesCount(ctx context.Context, scanID string) (int, error)
	GetScanProgressAggregated(ctx context.Context, scanID string) (*domain.ScanProgress, error)
	TouchScan(ctx context.Context, scanID string) error'''
    )

# 2. Append all missing functions to the end of the file
methods_to_append = '''

func (r *scanRepository) CreateTaskWithOutbox(ctx context.Context, task *domain.ScanTask, event *domain.OutboxEvent) error {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	taskQuery := `
		INSERT INTO scan_tasks (id, scan_id, task_key, url, method, params, headers, endpoint_hash, status, retry_count, max_retries, original_payload, payload_version, created_at, updated_at)
		VALUES (:id, :scan_id, :task_key, :url, :method, :params, :headers, :endpoint_hash, :status, :retry_count, :max_retries, :original_payload, :payload_version, :created_at, :updated_at)
	`
	if _, err := tx.NamedExecContext(ctx, taskQuery, task); err != nil {
		return err
	}

	outboxQuery := `
		INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at)
		VALUES (:id, :topic, :key, :payload, 'pending', 0, NOW(), NOW())
	`
	if _, err := tx.NamedExecContext(ctx, outboxQuery, event); err != nil {
		return err
	}

	return tx.Commit()
}

func (r *scanRepository) CreateTaskAtomicWithDedupe(ctx context.Context, taskKey string, task *domain.ScanTask, event *domain.OutboxEvent) (bool, error) {
	tx, err := r.db.BeginTxx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	taskQuery := `
		INSERT INTO scan_tasks (id, scan_id, task_key, url, method, params, headers, endpoint_hash, status, retry_count, max_retries, original_payload, payload_version, created_at, updated_at)
		VALUES (:id, :scan_id, :task_key, :url, :method, :params, :headers, :endpoint_hash, :status, :retry_count, :max_retries, :original_payload, :payload_version, :created_at, :updated_at)
		ON CONFLICT (task_key) DO NOTHING
	`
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

	outboxQuery := `
		INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at)
		VALUES (:id, :topic, :key, :payload, 'pending', 0, NOW(), NOW())
	`
	if _, err := tx.NamedExecContext(ctx, outboxQuery, event); err != nil {
		return false, err
	}

	return true, tx.Commit()
}

func (r *scanRepository) ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error) {
	query := `
		UPDATE scan_tasks
		SET 
			assigned_worker = $2, 
			lease_version = lease_version + 1,
			attempt_no = attempt_no + 1,
			heartbeat_at = NOW(), 
			updated_at = NOW(), 
			started_at = COALESCE(started_at, NOW()),
			status = 'leased'
		WHERE id = (
			SELECT id FROM scan_tasks WHERE id = $1 AND status IN ('pending', 'retrying') FOR UPDATE SKIP LOCKED
		)
		RETURNING *
	`
	var task domain.ScanTask
	err := r.db.QueryRowxContext(ctx, query, taskID, workerID).StructScan(&task)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			var status string
			checkQuery := `SELECT status FROM scan_tasks WHERE id = $1`
			errCheck := r.db.GetContext(ctx, &status, checkQuery, taskID)
			if errCheck != nil {
				return nil, domain.ClaimNotFound, nil
			}
			return nil, domain.ClaimAlreadyOwned, nil
		}
		return nil, domain.ClaimNotFound, err
	}
	return &task, domain.ClaimAcquired, nil
}

func (r *scanRepository) UpdateTaskStatus(ctx context.Context, id string, workerID string, leaseVersion int64, status string, errMsg *string) (string, error) {
	query := `
		UPDATE scan_tasks 
		SET status = $3, error_message = $4, updated_at = NOW(), finished_at = NOW() 
		WHERE id = $1 AND assigned_worker = $2 AND lease_version = $5 
		RETURNING status
	`
	var newStatus string
	err := r.db.QueryRowContext(ctx, query, id, workerID, status, errMsg, leaseVersion).Scan(&newStatus)
	return newStatus, err
}

func (r *scanRepository) TouchTaskHeartbeat(ctx context.Context, id string, workerID string, leaseVersion int64) error {
	query := `
		UPDATE scan_tasks 
		SET heartbeat_at = NOW(), updated_at = NOW() 
		WHERE id = $1 AND assigned_worker = $2 AND lease_version = $3
	`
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
		SET status = CASE WHEN retry_count < max_retries THEN 'retrying' ELSE 'failed' END, 
		    retry_count = CASE WHEN retry_count < max_retries THEN retry_count + 1 ELSE retry_count END, 
		    assigned_worker = NULL, 
		    error_message = 'Worker crashed (heartbeat timeout)', 
		    updated_at = NOW() 
		WHERE status IN ('leased', 'processing') 
		  AND heartbeat_at < NOW() - ($1 * INTERVAL '1 second')
		RETURNING *
	`

	var tasks []domain.ScanTask
	err = tx.SelectContext(ctx, &tasks, query, staleThresholdSeconds)
	if err != nil {
		return nil, err
	}

	for _, task := range tasks {
		if task.Status == "retrying" {
			payload := task.OriginalPayload

			outboxEvent := &domain.OutboxEvent{
				ID:           uuid.New(),
				Topic:        "endpoint-jobs",
				Key:          task.TaskKey,
				Payload:      payload,
				Status:       "pending",
				RetryCount:   0,
				CreatedAt:    time.Now(),
				NextRetryAt:  time.Now(),
			}
			outboxQuery := `
				INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, created_at, next_retry_at)
				VALUES (:id, :topic, :key, :payload, :status, :retry_count, :created_at, :next_retry_at)
			`
			if _, err := tx.NamedExecContext(ctx, outboxQuery, outboxEvent); err != nil {
				return nil, err
			}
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

	query := `
		UPDATE scan_tasks 
		SET status = 'pending', retry_count = 0, assigned_worker = NULL, error_message = NULL, updated_at = NOW() 
		WHERE scan_id = $1 AND status = 'failed' 
		RETURNING *
	`
	var tasks []domain.ScanTask
	err = tx.SelectContext(ctx, &tasks, query, scanID)
	if err != nil {
		return err
	}

	for _, task := range tasks {
		payload := task.OriginalPayload
		outboxEvent := &domain.OutboxEvent{
			ID:           uuid.New(),
			Topic:        "endpoint-jobs",
			Key:          task.TaskKey,
			Payload:      payload,
			Status:       "pending",
			RetryCount:   0,
			CreatedAt:    time.Now(),
			NextRetryAt:  time.Now(),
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
	query := `
		UPDATE outbox_events
		SET status = 'processing', updated_at = NOW()
		WHERE id IN (
			SELECT id FROM outbox_events
			WHERE status IN ('pending', 'failed') AND next_retry_at <= NOW()
			ORDER BY created_at ASC
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		RETURNING *
	`
	err := r.db.SelectContext(ctx, &events, query, limit)
	return events, err
}

func (r *scanRepository) MarkOutboxEventPublished(ctx context.Context, eventID string) error {
	query := `UPDATE outbox_events SET status = 'published', updated_at = NOW() WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, eventID)
	return err
}

func (r *scanRepository) MarkOutboxEventFailed(ctx context.Context, eventID string) error {
	query := `
		UPDATE outbox_events
		SET status = 'failed',
		    retry_count = retry_count + 1,
		    next_retry_at = NOW() + (random() * POWER(2, retry_count) * INTERVAL '1 second'),
		    updated_at = NOW()
		WHERE id = $1
	`
	_, err := r.db.ExecContext(ctx, query, eventID)
	return err
}

func (r *scanRepository) MarkOutboxEventDead(ctx context.Context, eventID string, reason string) error {
	query := `UPDATE outbox_events SET status = 'dead', error_message = $2, updated_at = NOW() WHERE id = $1`
	_, err := r.db.ExecContext(ctx, query, eventID, reason)
	return err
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
	query := `
		SELECT 
			COUNT(id) as total_tasks,
			SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as completed_tasks,
			SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_tasks,
			SUM(CASE WHEN status IN ('pending', 'retrying') THEN 1 ELSE 0 END) as pending_tasks,
			SUM(CASE WHEN status IN ('processing', 'leased') THEN 1 ELSE 0 END) as processing_tasks
		FROM scan_tasks
		WHERE scan_id = $1
	`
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

'''
if 'CreateTaskWithOutbox' not in code:
    code += methods_to_append

with open('internal/core/repository/scan_repo.go', 'w', encoding='utf-8') as f:
    f.write(code)

print("scan_repo.go updated successfully")
