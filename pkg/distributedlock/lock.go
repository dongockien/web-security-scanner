package distributedlock

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

type Lease struct {
	Key      string
	Owner    string
	Token    string
	Epoch    int64
	ExpireAt time.Time
}

var (
	// Lua script to refresh a lock ONLY if the token matches
	refreshScript = redis.NewScript(`
		if redis.call("get", KEYS[1]) == ARGV[1] then
			return redis.call("pexpire", KEYS[1], ARGV[2])
		else
			return 0
		end
	`)

	// Lua script to release a lock ONLY if the token matches
	releaseScript = redis.NewScript(`
		if redis.call("get", KEYS[1]) == ARGV[1] then
			return redis.call("del", KEYS[1])
		else
			return 0
		end
	`)
)

type LockManager struct {
	client *redis.Client
}

func NewLockManager(client *redis.Client) *LockManager {
	return &LockManager{
		client: client,
	}
}

// Acquire attempts to acquire a lock for a given key.
func (m *LockManager) Acquire(ctx context.Context, key string, owner string, ttl time.Duration) (*Lease, error) {
	token := uuid.New().String()
	
	// Increment epoch first to get a monotonic fencing token
	epochKey := "lock_epoch:" + key
	epoch, err := m.client.Incr(ctx, epochKey).Result()
	if err != nil {
		return nil, err
	}

	lockKey := "lock:" + key
	success, err := m.client.SetNX(ctx, lockKey, token, ttl).Result()
	if err != nil {
		return nil, err
	}

	if !success {
		return nil, nil // Lock currently held by someone else
	}

	return &Lease{
		Key:      lockKey,
		Owner:    owner,
		Token:    token,
		Epoch:    epoch,
		ExpireAt: time.Now().Add(ttl),
	}, nil
}

// Refresh attempts to renew an existing lease.
func (m *LockManager) Refresh(ctx context.Context, lease *Lease, ttl time.Duration) (bool, error) {
	res, err := refreshScript.Run(ctx, m.client, []string{lease.Key}, lease.Token, int64(ttl/time.Millisecond)).Result()
	if err != nil {
		return false, err
	}

	success := res.(int64) == 1
	if success {
		lease.ExpireAt = time.Now().Add(ttl)
	}
	return success, nil
}

// Release attempts to safely release an existing lease.
func (m *LockManager) Release(ctx context.Context, lease *Lease) (bool, error) {
	res, err := releaseScript.Run(ctx, m.client, []string{lease.Key}, lease.Token).Result()
	if err != nil {
		return false, err
	}
	
	return res.(int64) == 1, nil
}
