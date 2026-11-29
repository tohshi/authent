package redis

import (
	"context"
	"errors"
	"time"

	client "github.com/redis/go-redis/v9"
)

var increment = client.NewScript(`
local count = redis.call('INCR', KEYS[1])
if count == 1 then
	redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return count
`)

func (s *Store) Increment(ctx context.Context, tenant, key string, period time.Duration) (int64, error) {
	if period < time.Millisecond {
		return 0, errors.New("authent/redis: counter window must be at least one millisecond")
	}
	return increment.Run(ctx, s.client, []string{s.tenant(tenant) + "c:" + key}, period.Milliseconds()).Int64()
}
