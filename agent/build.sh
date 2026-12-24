#!/bin/sh
# Rebuild all agent binaries (needs Go 1.25+, or Docker: see README).
set -e
cd "$(dirname "$0")"
go vet ./... && go test ./...
export CGO_ENABLED=0
for t in linux/amd64 linux/arm64 windows/amd64; do
  ext=; [ "${t%/*}" = windows ] && ext=.exe
  GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -ldflags="-s -w" -o "dist/rootferret-agent-${t%/*}-${t#*/}$ext" ./cmd/agent
done
ls -lh dist
