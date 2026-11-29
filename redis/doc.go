// Package redis keeps authent sessions, pending ceremonies and replay
// markers in Redis. The caller supplies a connected go-redis client.
// Use a shared namespace across instances that serve the same authent data.
package redis
