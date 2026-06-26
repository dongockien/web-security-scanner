package circuitbreaker

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

var (
	ErrCircuitOpen = errors.New("circuit breaker is OPEN")
)

// cbScript is an atomic Lua script managing the Half-Open single-flight and Sliding Window.
// KEYS[1]: cb state hash key ("cb:state:<key>")
// KEYS[2]: cb failures zset key ("cb:fails:<key>")
// ARGV[1]: current time in millis
// ARGV[2]: threshold count
// ARGV[3]: window size in millis
// ARGV[4]: recovery timeout in millis
//
// Returns:
// 1 -> Allowed (CLOSED or HALF-OPEN probe acquired)
// 0 -> Denied (OPEN)
var cbScript = redis.NewScript(`
	local state_key = KEYS[1]
	local fails_key = KEYS[2]
	local now = tonumber(ARGV[1])
	local threshold = tonumber(ARGV[2])
	local window = tonumber(ARGV[3])
	local recovery_timeout = tonumber(ARGV[4])

	local state = redis.call("hget", state_key, "state")
	if not state or state == "CLOSED" then
		-- Check failures in sliding window
		redis.call("zremrangebyscore", fails_key, "-inf", now - window)
		local fails = redis.call("zcard", fails_key)
		if fails >= threshold then
			-- Transition to OPEN
			redis.call("hset", state_key, "state", "OPEN", "opened_at", now)
			redis.call("pexpire", state_key, recovery_timeout)
			return 0
		end
		return 1
	elseif state == "OPEN" then
		-- Check if recovery timeout expired
		local opened_at = tonumber(redis.call("hget", state_key, "opened_at"))
		if now - opened_at >= recovery_timeout then
			-- Transition to HALF-OPEN, only allow ONE probe
			redis.call("hset", state_key, "state", "HALF-OPEN", "opened_at", now)
			-- Renew expire to avoid leak
			redis.call("pexpire", state_key, recovery_timeout)
			return 1
		end
		return 0
	elseif state == "HALF-OPEN" then
		-- Only 1 worker is allowed to probe at a time, so deny others
		return 0
	end
	return 1
`)

type RedisCircuitBreaker struct {
	client          *redis.Client
	threshold       int
	window          time.Duration
	recoveryTimeout time.Duration
}

func NewRedisCircuitBreaker(client *redis.Client, threshold int, window, recoveryTimeout time.Duration) *RedisCircuitBreaker {
	return &RedisCircuitBreaker{
		client:          client,
		threshold:       threshold,
		window:          window,
		recoveryTimeout: recoveryTimeout,
	}
}

func (cb *RedisCircuitBreaker) Allow(ctx context.Context, key string) error {
	stateKey := "cb:state:" + key
	failsKey := "cb:fails:" + key
	now := time.Now().UnixMilli()

	res, err := cbScript.Run(ctx, cb.client, []string{stateKey, failsKey},
		now,
		cb.threshold,
		cb.window.Milliseconds(),
		cb.recoveryTimeout.Milliseconds(),
	).Result()

	if err != nil {
		return err
	}

	if res.(int64) == 0 {
		return ErrCircuitOpen
	}
	return nil
}

func (cb *RedisCircuitBreaker) RecordFailure(ctx context.Context, key string) {
	failsKey := "cb:fails:" + key
	now := float64(time.Now().UnixMilli())
	cb.client.ZAdd(ctx, failsKey, redis.Z{Score: now, Member: now})
	cb.client.Expire(ctx, failsKey, cb.window)

	// If in HALF-OPEN, a failure reverts it to OPEN.
	stateKey := "cb:state:" + key
	state, _ := cb.client.HGet(ctx, stateKey, "state").Result()
	if state == "HALF-OPEN" {
		cb.client.HSet(ctx, stateKey, "state", "OPEN", "opened_at", int64(now))
		cb.client.PExpire(ctx, stateKey, cb.recoveryTimeout)
	}
}

func (cb *RedisCircuitBreaker) RecordSuccess(ctx context.Context, key string) {
	stateKey := "cb:state:" + key
	state, _ := cb.client.HGet(ctx, stateKey, "state").Result()
	if state == "HALF-OPEN" {
		// Close the circuit
		cb.client.Del(ctx, stateKey)
	}
}
