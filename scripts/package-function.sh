#!/usr/bin/env bash
# Пакет развёртывания Function (Flex Consumption, Node 22) из этого каталога:
#   ota/scripts/package-function.sh server|gate <out.zip>
# В пакет — только код приложения, общий lib/ и production-зависимости (npm ci --omit=dev).
# Деплой — отдельной учёткой (не sign/write connections), см. docs/deploy/ota-self-hosted-runbook.md.
set -euo pipefail

APP="${1:-}"
OUT="${2:-}"
[[ "$APP" == server || "$APP" == gate ]] || { echo "usage: $0 server|gate <out.zip>" >&2; exit 2; }
[[ -n "$OUT" ]] || { echo "usage: $0 server|gate <out.zip>" >&2; exit 2; }

OTA="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf -- "$STAGE"' EXIT

mkdir -p "$STAGE/$APP"
cp -R "$OTA/lib" "$STAGE/lib"
cp -R "$OTA/$APP/src" "$STAGE/$APP/src"
cp "$OTA/$APP/host.json" "$STAGE/host.json"
cp "$OTA/package-lock.json" "$STAGE/package-lock.json"
# package.json пакета: тот же lock, main — точка входа приложения.
node -e '
  const pkg = require(process.argv[1]);
  pkg.main = `${process.argv[2]}/src/index.mjs`;
  delete pkg.scripts;
  require("fs").writeFileSync(process.argv[3], JSON.stringify(pkg, null, 2) + "\n");
' "$OTA/package.json" "$APP" "$STAGE/package.json"
(cd "$STAGE" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund >/dev/null)
OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"
rm -f "$OUT"
(cd "$STAGE" && zip -qr -X "$OUT" .)
echo "packaged $APP → $OUT"
