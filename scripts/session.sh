#!/usr/bin/env bash
set -euo pipefail

PORT="${GEMINI_MCP_PORT:-3847}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TAILSCALE_BIN="${TAILSCALE_BIN:-$(command -v tailscale || true)}"

if [[ -z "$TAILSCALE_BIN" ]]; then
  echo "Error: tailscale CLI not found in PATH." >&2
  exit 1
fi

if [[ ! -f "$ROOT_DIR/dist/src/cli.js" ]]; then
  echo "Building project first..."
  (cd "$ROOT_DIR" && pnpm run build)
fi

cleanup() {
  echo ""
  echo "Closing Tailscale Funnel on port ${PORT}..."
  "$TAILSCALE_BIN" funnel --https=443 off >/dev/null 2>&1 || "$TAILSCALE_BIN" funnel reset >/dev/null 2>&1 || true
  echo "Funnel stopped."
}
trap cleanup EXIT INT TERM

# Resolve Tailscale DNS name if GEMINI_MCP_PUBLIC_URL is not already set.
if [[ -z "${GEMINI_MCP_PUBLIC_URL:-}" ]]; then
  TS_DNS="$("$TAILSCALE_BIN" status --json 2>/dev/null | node -e '
    const fs = require("fs");
    try {
      const data = JSON.parse(fs.readFileSync(0, "utf8"));
      const name = (data.Self && data.Self.DNSName) ? data.Self.DNSName.replace(/\.$/, "") : "";
      process.stdout.write(name);
    } catch {}
  ')"
  if [[ -n "$TS_DNS" ]]; then
    export GEMINI_MCP_PUBLIC_URL="https://${TS_DNS}"
  fi
fi

echo "Starting Tailscale Funnel -> http://127.0.0.1:${PORT} ..."
"$TAILSCALE_BIN" funnel --bg "http://127.0.0.1:${PORT}"

echo "Funnel active! Press Ctrl+C when finished to stop both server and Funnel."
exec node "$ROOT_DIR/dist/src/cli.js" start
