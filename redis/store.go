package redis

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	client "github.com/redis/go-redis/v9"

	"github.com/tohshi/authent/store"
)

// Store is a Redis ephemeral store. It is safe for concurrent use.
type Store struct {
	client *client.Client
	prefix string
}

var (
	_ store.Store        = (*Store)(nil)
	_ store.PendingStore = (*Store)(nil)
	_ store.CounterStore = (*Store)(nil)
)

// New returns a Store in namespace. The namespace may be empty for a
// deployment that has sole use of the authent key space on the server.
// The caller owns c. Redis standalone and Sentinel clients are supported.
func New(c *client.Client, namespace string) (*Store, error) {
	if c == nil {
		return nil, errors.New("authent/redis: nil client")
	}
	return &Store{c, "authent:v1:" + keyPart(namespace) + ":"}, nil
}

// Encode each namespace component so arbitrary identifier bytes cannot
// overlap a neighboring Redis key prefix or glob pattern.
func keyPart(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func (s *Store) tenant(tenant string) string { return s.prefix + keyPart(tenant) + ":" }

const redisTime = `
local clock = redis.call('TIME')
local now = clock[1] * 1000 + math.floor(clock[2] / 1000)
`

var saveSession = client.NewScript(redisTime + `
local version = redis.call('HGET', KEYS[1], 'version')
if (version or '0') ~= ARGV[1] then
	return 0
end
if version and redis.call('HGET', KEYS[1], 'subject') ~= ARGV[3] then
	return 0
end
local untilms = tonumber(ARGV[5])
if untilms <= now then
	redis.call('DEL', KEYS[1])
	redis.call('ZREM', KEYS[2], ARGV[7])
	return 1
end
redis.call('HSET', KEYS[1], 'version', ARGV[2], 'subject', ARGV[3],
	'expires', ARGV[4], 'data', ARGV[6], 'index', KEYS[2])
redis.call('PEXPIREAT', KEYS[1], untilms)
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', now)
redis.call('ZADD', KEYS[2], untilms, ARGV[7])
local newest = redis.call('ZRANGE', KEYS[2], -1, -1, 'WITHSCORES')
redis.call('PEXPIREAT', KEYS[2], newest[2])
return 1
`)

var deleteSession = client.NewScript(`
local version = redis.call('HGET', KEYS[1], 'version')
if ARGV[1] ~= '0' and version ~= ARGV[1] then
	return 0
end
if version then
	local index = redis.call('HGET', KEYS[1], 'index')
	redis.call('DEL', KEYS[1])
	if index then
		redis.call('ZREM', index, ARGV[2])
	end
end
return 1
`)

var listSessions = client.NewScript(redisTime + `
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
local out = {}
for _, key in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
	local r = redis.call('HMGET', ARGV[1] .. key, 'subject', 'version', 'expires', 'data')
	if r[1] == ARGV[2] then
		out[#out + 1] = key
		out[#out + 1] = r
	else
		redis.call('ZREM', KEYS[1], key)
	end
end
return out
`)

var deleteSessions = client.NewScript(`
for _, key in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
	local session = ARGV[1] .. key
	if redis.call('HGET', session, 'subject') == ARGV[2] then
		redis.call('DEL', session)
	end
end
redis.call('DEL', KEYS[1])
return 1
`)

func (s *Store) SaveSession(ctx context.Context, tenant, key string, r store.Session) error {
	if r.Version == 0 {
		return store.ErrConflict
	}
	base := s.tenant(tenant)
	n, err := saveSession.Run(ctx, s.client, []string{base + "s:" + key, base + "i:" + keyPart(r.Subject)},
		strconv.FormatUint(r.Version-1, 10), strconv.FormatUint(r.Version, 10),
		r.Subject, r.ExpiresAt.UnixNano(), expiryMillis(r.ExpiresAt), r.Data, key).Int()
	if err == nil && n == 0 {
		return store.ErrConflict
	}
	return err
}

func (s *Store) LoadSession(ctx context.Context, tenant, key string) (store.Session, error) {
	fields, err := s.client.HMGet(ctx, s.tenant(tenant)+"s:"+key, "subject", "version", "expires", "data").Result()
	if err != nil {
		return store.Session{}, err
	}
	return decodeSession(fields)
}

func decodeSession(fields []any) (store.Session, error) {
	if len(fields) != 4 {
		return store.Session{}, errors.New("authent/redis: malformed session")
	}
	if fields[0] == nil {
		return store.Session{}, store.ErrNotFound
	}
	subject, subjectOK := fields[0].(string)
	version, versionOK := fields[1].(string)
	expires, expiresOK := fields[2].(string)
	data, dataOK := fields[3].(string)
	n, versionErr := strconv.ParseUint(version, 10, 64)
	ts, expiryErr := strconv.ParseInt(expires, 10, 64)
	if !subjectOK || !versionOK || !expiresOK || !dataOK || versionErr != nil || n == 0 || expiryErr != nil {
		return store.Session{}, errors.New("authent/redis: malformed session")
	}
	t := time.Unix(0, ts)
	if !time.Now().Before(t) {
		return store.Session{}, store.ErrNotFound
	}
	return store.Session{Subject: subject, Version: n, ExpiresAt: t, Data: []byte(data)}, nil
}

func (s *Store) DeleteSession(ctx context.Context, tenant, key string, version uint64) error {
	n, err := deleteSession.Run(ctx, s.client, []string{s.tenant(tenant) + "s:" + key},
		strconv.FormatUint(version, 10), key).Int()
	if err == nil && n == 0 {
		return store.ErrConflict
	}
	return err
}

func (s *Store) ListSessions(ctx context.Context, tenant, subject string) (map[string]store.Session, error) {
	base := s.tenant(tenant)
	values, err := listSessions.Run(ctx, s.client, []string{base + "i:" + keyPart(subject)}, base+"s:", subject).Slice()
	if err != nil {
		return nil, err
	}
	out := make(map[string]store.Session, len(values)/2)
	if len(values)%2 != 0 {
		return nil, errors.New("authent/redis: malformed session list")
	}
	for i := 0; i < len(values); i += 2 {
		key, keyOK := values[i].(string)
		fields, fieldsOK := values[i+1].([]any)
		if !keyOK || !fieldsOK {
			return nil, errors.New("authent/redis: malformed session list")
		}
		r, err := decodeSession(fields)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[key] = r
	}
	return out, nil
}

func (s *Store) DeleteSessions(ctx context.Context, tenant, subject string) error {
	base := s.tenant(tenant)
	return deleteSessions.Run(ctx, s.client, []string{base + "i:" + keyPart(subject)}, base+"s:", subject).Err()
}

func expiryMillis(t time.Time) int64 {
	millis := t.UnixMilli()
	if t.Nanosecond()%int(time.Millisecond) != 0 {
		millis++
	}
	return millis
}
