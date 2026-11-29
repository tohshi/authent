package redis

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	client "github.com/redis/go-redis/v9"

	"github.com/tohshi/authent/store"
)

var putPending = client.NewScript(redisTime + `
if redis.call('EXISTS', KEYS[1]) == 1 then
	return 0
end
if tonumber(ARGV[2]) > now then
	redis.call('SET', KEYS[1], ARGV[1], 'PXAT', ARGV[2])
end
return 1
`)

func (s *Store) PutPending(ctx context.Context, tenant, key string, p store.Pending) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	n, err := putPending.Run(ctx, s.client, []string{s.tenant(tenant) + "p:" + key}, data, expiryMillis(p.ExpiresAt)).Int()
	if err == nil && n == 0 {
		return store.ErrConflict
	}
	return err
}

func (s *Store) PeekPending(ctx context.Context, tenant, key string) (store.Pending, error) {
	return decodePending(s.client.Get(ctx, s.tenant(tenant)+"p:"+key).Bytes())
}

func (s *Store) TakePending(ctx context.Context, tenant, key string) (store.Pending, error) {
	return decodePending(s.client.GetDel(ctx, s.tenant(tenant)+"p:"+key).Bytes())
}

func decodePending(data []byte, err error) (store.Pending, error) {
	if errors.Is(err, client.Nil) {
		return store.Pending{}, store.ErrNotFound
	}
	if err != nil {
		return store.Pending{}, err
	}
	var p store.Pending
	if err := json.Unmarshal(data, &p); err != nil {
		return store.Pending{}, err
	}
	if !p.ExpiresAt.After(time.Now()) {
		return store.Pending{}, store.ErrNotFound
	}
	return p, nil
}
