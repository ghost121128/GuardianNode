#!/bin/zsh
set -eu
cd "${0:A:h}"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
export PORT="${PORT:-4317}"
url="http://127.0.0.1:$PORT"
if curl -fsS --max-time 2 "$url/api/health" 2>/dev/null | grep -q '"mode":"demo"'; then
  open "$url"
  exit
fi
if [[ ! -d node_modules ]]; then npm ci --no-audit --no-fund; fi
if [[ ! -f frontend/dist/index.html ]]; then
  npm --prefix frontend ci --no-audit --no-fund
  npm run build
fi
echo "Starting the sample stream on $url"
echo "Stop GuardianNode with Control-C in this window."
(
  for attempt in {1..40}; do
    if curl -fsS --max-time 1 "$url/api/health" 2>/dev/null | grep -q '"mode":"demo"'; then
      open "$url"
      break
    fi
    sleep 0.3
  done
) &
exec node backend/server.js
