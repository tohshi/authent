#!/usr/bin/env bash
# Build one adapter from a fresh, external consumer module.
set -euo pipefail

adapter=${1:?usage: check-adapter-consumer.sh redis|pgx [--local]}
case "$adapter" in
  redis|pgx) ;;
  *) exit 2 ;;
esac
case "${2:-}" in
  ''|--local) ;;
  *) exit 2 ;;
esac

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
consumer_dir=$(mktemp -d)
trap 'rm -rf "$consumer_dir"' EXIT

cd "$consumer_dir"
export GOWORK=off
go mod init example.com/authent-adapter-consumer
go mod edit -require="github.com/tohshi/authent/$adapter@v0.0.0"
go mod edit -replace="github.com/tohshi/authent/$adapter=$repo_root/$adapter"
if [ "${2:-}" = "--local" ]; then
  go mod edit -replace="github.com/tohshi/authent=$repo_root"
fi

cat > consumer_test.go <<GO
package consumer

import _ "github.com/tohshi/authent/$adapter"
GO

go mod tidy
go test ./...
