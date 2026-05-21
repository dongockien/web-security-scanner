import re

with open('internal/core/repository/scan_repo.go', 'r', encoding='utf-8') as f:
    code = f.read()

# 1. Interface
code = code.replace(
    'ClaimTask(ctx context.Context, taskID string, workerID string) (domain.ClaimTaskResult, error)',
    'ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error)'
)
code = code.replace(
    'UpdateTaskStatus(ctx context.Context, id string, status string, errMsg *string) (string, error)',
    'UpdateTaskStatus(ctx context.Context, id string, workerID string, leaseVersion int64, status string, errMsg *string) (string, error)'
)
code = code.replace(
    'TouchTaskHeartbeat(ctx context.Context, id string) error',
    'TouchTaskHeartbeat(ctx context.Context, id string, workerID string, leaseVersion int64) error'
)
code = code.replace(
    'ResetZombieTasks(ctx context.Context, staleThresholdSeconds int) ([]domain.ScanTask, error)',
    'ResetZombieTasks(ctx context.Context, staleThresholdSeconds int) ([]domain.ScanTask, error)\n\tCleanupOldOutboxEvents(ctx context.Context, days int) error\n\tReplayDeadTasksForScan(ctx context.Context, scanID string) error'
)

# 2. CreateTaskWithOutbox & CreateTaskAtomicWithDedupe
repl1 = '''func (r *scanRepository) CreateTaskWithOutbox(ctx context.Context, task *domain.ScanTask, event *domain.OutboxEvent) error {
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

func (r *scanRepository) FetchPendingOutboxEvents'''

code = re.sub(
    r'func \(r \*scanRepository\) CreateTaskWithOutbox.*?func \(r \*scanRepository\) FetchPendingOutboxEvents',
    repl1,
    code,
    flags=re.DOTALL
)

# 3. MarkOutboxEventFailed full jitter
code = code.replace(
    "next_retry_at = NOW() + (POWER(2, retry_count) * INTERVAL '1 second')",
    "next_retry_at = NOW() + (random() * POWER(2, retry_count) * INTERVAL '1 second')"
)

# 4. ClaimTask, UpdateTaskStatus, TouchTaskHeartbeat, ResetZombieTasks, CleanupOldOutboxEvents, ReplayDeadTasksForScan
repl2 = '''func (r *scanRepository) ClaimTask(ctx context.Context, taskID string, workerID string) (*domain.ScanTask, domain.ClaimTaskResult, error) {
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
		if err == sql.ErrNoRows {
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
'''
code = re.sub(
    r'func \(r \*scanRepository\) ClaimTask.*?func \(r \*scanRepository\) CreateTask',
    repl2 + "\nfunc (r *scanRepository) CreateTask",
    code,
    flags=re.DOTALL
)

with open('internal/core/repository/scan_repo.go', 'w', encoding='utf-8') as f:
    f.write(code)

print("scan_repo.go updated successfully")
