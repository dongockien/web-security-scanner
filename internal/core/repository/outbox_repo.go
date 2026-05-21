package repository

import (
	"context"

	"github.com/dongockien/web-security-scanner/internal/core/domain"
	"github.com/jmoiron/sqlx"
)

type OutboxRepository interface {
	InsertWithTx(ctx context.Context, tx *sqlx.Tx, event *domain.OutboxEvent) error
	GetUnpublished(ctx context.Context, limit int) ([]domain.OutboxEvent, error)
	MarkPublished(ctx context.Context, id string) error
	MarkRetry(ctx context.Context, id string) error
	MarkFailed(ctx context.Context, id string, reason string) error
}

type outboxRepository struct {
	db *sqlx.DB
}

func NewOutboxRepository(db *sqlx.DB) OutboxRepository {
	return &outboxRepository{db: db}
}

func (r *outboxRepository) InsertWithTx(ctx context.Context, tx *sqlx.Tx, event *domain.OutboxEvent) error {
	query := `
		INSERT INTO outbox_events (id, topic, key, payload, status, retry_count, next_retry_at, created_at)
		VALUES (:id, :topic, :key, :payload, 'pending', 0, NOW(), NOW())
	`
	_, err := tx.NamedExecContext(ctx, query, event)
	return err
}

func (r *outboxRepository) GetUnpublished(ctx context.Context, limit int) ([]domain.OutboxEvent, error) {
	// [PRODUCTION-GRADE]: Atomic UPDATE ... RETURNING để khóa và gia hạn trong 1 lệnh duy nhất.
	// Tránh được autocommit mất khóa và race condition khi nhiều worker cùng lấy.
	query := `
		UPDATE outbox_events
		SET next_retry_at = NOW() + INTERVAL '1 minute'
		WHERE id IN (
			SELECT id
			FROM outbox_events
			WHERE status = 'pending' AND next_retry_at <= NOW()
			ORDER BY created_at ASC
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		)
		RETURNING id, topic, key, payload, status, retry_count, next_retry_at, created_at
	`
	var events []domain.OutboxEvent
	err := r.db.SelectContext(ctx, &events, query, limit)
	return events, err
}

func (r *outboxRepository) MarkPublished(ctx context.Context, id string) error {
	query := `
		UPDATE outbox_events
		SET status = 'published', published_at = NOW()
		WHERE id = $1
	`
	_, err := r.db.ExecContext(ctx, query, id)
	return err
}

func (r *outboxRepository) MarkRetry(ctx context.Context, id string) error {
	// Tăng retry_count và lùi thời gian thử lại theo cấp số nhân (Exponential Backoff)
	query := `
		UPDATE outbox_events
		SET retry_count = retry_count + 1,
		    next_retry_at = NOW() + (POWER(2, LEAST(retry_count, 10)) * INTERVAL '1 second')
		WHERE id = $1
	`
	_, err := r.db.ExecContext(ctx, query, id)
	return err
}

func (r *outboxRepository) MarkFailed(ctx context.Context, id string, reason string) error {
	query := `
		UPDATE outbox_events
		SET status = 'failed', error_message = $1
		WHERE id = $2
	`
	_, err := r.db.ExecContext(ctx, query, reason, id)
	return err
}
