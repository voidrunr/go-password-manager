#!/usr/bin/env bash
set -euo pipefail

unset GOPHKEEPER_SERVER GOPHKEEPER_TRANSPORT GOPHKEEPER_TIMEOUT \
  GOPHKEEPER_CLIENT_DIR GOPHKEEPER_TLS

SERVER_URL="${SERVER_URL:-http://127.0.0.1:8080}"
TOXIPROXY_API="${TOXIPROXY_API:-http://127.0.0.1:8474}"
PROXY_ADDR="${PROXY_ADDR:-127.0.0.1:8666}"
PROXY_LISTEN="${PROXY_LISTEN:-0.0.0.0:8666}"
UPSTREAM="${UPSTREAM:-server:8080}"
CLIENT_BIN="${CLIENT_BIN:-build/gophkeeper}"
SETUP_TIMEOUT="${SETUP_TIMEOUT:-30s}"
TIMEOUT="${TIMEOUT:-2s}"
LATENCY_MS="${LATENCY_MS:-40000}"

LOGIN="tox-$(date +%s)-$$"
PASSWORD="${PASSWORD:-toxiproxy-test-password}"
DIR="$(mktemp -d)"

cleanup() {
  curl -fsS -X DELETE "$TOXIPROXY_API/proxies/gk" >/dev/null 2>&1 || true
  rm -rf "$DIR"
}

trap cleanup EXIT

if [[ ! -x "$CLIENT_BIN" ]]; then
  make build
fi

if ! curl -fsS "$SERVER_URL/healthz" >/dev/null; then
  echo "server is not reachable at $SERVER_URL (run: make toxiproxy-up)" >&2
  exit 1
fi

client() {
  "$CLIENT_BIN" -server "$SERVER_URL" -transport http -timeout "$SETUP_TIMEOUT" -dir "$DIR" "$@"
}

client register -login "$LOGIN" -password "$PASSWORD"
client add -kind text -title toxiproxy -text hello -password "$PASSWORD"
client sync -password "$PASSWORD"

curl -fsS -X DELETE "$TOXIPROXY_API/proxies/gk" >/dev/null 2>&1 || true

curl -fsS -X POST "$TOXIPROXY_API/proxies" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"gk\",\"listen\":\"$PROXY_LISTEN\",\"upstream\":\"$UPSTREAM\",\"enabled\":true}" \
  >/dev/null

curl -fsS -X POST "$TOXIPROXY_API/proxies/gk/toxics" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"latency_downstream\",\"type\":\"latency\",\"stream\":\"downstream\",\"attributes\":{\"latency\":$LATENCY_MS,\"jitter\":0}}" \
  >/dev/null

run=("$CLIENT_BIN" -server "$PROXY_ADDR" -transport http -timeout "$TIMEOUT" -dir "$DIR" sync -password "$PASSWORD")

if command -v timeout >/dev/null 2>&1; then
  run=(timeout 10s "${run[@]}")
fi

set +e

output="$("${run[@]}" 2>&1)"
status=$?

set -e

printf '%s\n' "$output"

if [[ "$status" -eq 124 ]]; then
  echo "FAIL: client hung instead of respecting -timeout $TIMEOUT" >&2
  exit 1
fi

if [[ "$status" -eq 0 ]]; then
  echo "FAIL: sync through the toxic proxy unexpectedly succeeded" >&2
  exit 1
fi

if ! grep -Eqi 'deadline exceeded|timed out|timeout' <<<"$output"; then
  echo "FAIL: sync failed for an unexpected reason (exit $status)" >&2
  exit 1
fi

echo "OK: sync timed out through the ${LATENCY_MS}ms latency toxic"
