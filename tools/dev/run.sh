#!/usr/bin/env bash
# Run v0s against local PostgreSQL. Starts the Nais API mock for the duration, unless
# NAIS_API_GRPC_ADDRESS points elsewhere or something already listens on localhost:3001.
set -euo pipefail

export DATABASE_URL=${DATABASE_URL:-postgres://postgres:postgres@localhost:5433/v0s?sslmode=disable}
export NAIS_API_GRPC_ADDRESS=${NAIS_API_GRPC_ADDRESS:-localhost:3001}
export GITHUB_ORGANIZATIONS=${GITHUB_ORGANIZATIONS:-navikt,nais}
export TRIVY_DB_DIR=${TRIVY_DB_DIR:-.dev/trivy-db}
export LISTEN_ADDR=${LISTEN_ADDR:-localhost:50051}
export PROBE_ADDR=${PROBE_ADDR:-localhost:8080}

if [ "$NAIS_API_GRPC_ADDRESS" = localhost:3001 ] && ! nc -z localhost 3001 2>/dev/null; then
  # A built binary rather than go run, so that killing the PID stops the server.
  go build -o .dev/bin/naisapi-mock ./tools/dev/naisapi-mock
  .dev/bin/naisapi-mock -fixture "${FIXTURE:-.dev/workloads.json,tools/dev/example-workloads.json}" &
  mock=$!
  trap 'kill "$mock" 2>/dev/null || true' EXIT
fi

go run ./cmd/v0s
