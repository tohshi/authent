#!/usr/bin/env bash
# Builds the Redis module from a fresh consumer module without a replace
# for the root module, as a user of the published module would.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
consumer_dir=$(mktemp -d)
trap 'rm -rf "$consumer_dir"' EXIT

cd "$consumer_dir"
go mod init example.com/authent-redis-consumer
go mod edit -require=github.com/tohshi/authent/redis@v0.0.0
go mod edit -replace="github.com/tohshi/authent/redis=$repo_root/redis"

cat > consumer_test.go <<'GO'
package consumer

import _ "github.com/tohshi/authent/redis"
GO

GOWORK=off go mod tidy
GOWORK=off go test ./...
