#!/usr/bin/env bash

set -uo pipefail

mode="${1:-}"
if [ "$mode" = "down" ]; then
  pkill -x wireproxy >/dev/null 2>&1 || true
  exit 0
fi
if [ "$mode" != "up" ]; then
  exit 2
fi

proxy="http://127.0.0.1:25345"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "proxy=" >> "$GITHUB_OUTPUT"
fi
if [ -z "${DTV_EGRESS:-}" ]; then
  exit 0
fi

dir="${RUNNER_TEMP:-/tmp}"
bin="$dir/wireproxy"
conf="$dir/egress.conf"
ok=1
curl -fsSL -o "$dir/wireproxy.tar.gz" \
  https://github.com/windtf/wireproxy/releases/download/v1.1.3/wireproxy_linux_amd64.tar.gz >/dev/null 2>&1 || ok=0
if [ "$ok" -eq 1 ]; then
  tar -xzf "$dir/wireproxy.tar.gz" -C "$dir" >/dev/null 2>&1 || ok=0
  chmod +x "$bin" >/dev/null 2>&1 || ok=0
fi
if [ "$ok" -eq 1 ]; then
  python3 "$(dirname "$0")/egress_conf.py" "$conf" >/dev/null 2>&1 || ok=0
fi
if [ "$ok" -eq 1 ]; then
  "$bin" -c "$conf" -n >/dev/null 2>&1 || ok=0
fi
if [ "$ok" -eq 1 ]; then
  "$bin" -c "$conf" -s -d >/dev/null 2>&1 || ok=0
fi
if [ "$ok" -eq 1 ]; then
  for _ in $(seq 1 12); do
    if curl -fsS --max-time 5 -x "$proxy" \
      https://www.cloudflare.com/cdn-cgi/trace >/dev/null 2>&1; then
      if [ -n "${GITHUB_OUTPUT:-}" ]; then
        echo "proxy=$proxy" >> "$GITHUB_OUTPUT"
      fi
      exit 0
    fi
    sleep 1
  done
fi

pkill -x wireproxy >/dev/null 2>&1 || true
exit 0
