#!/usr/bin/env bash
# Capture the Ratchet UI states for the README and the submission video.
#
#   ./scripts/screenshots.sh [output-dir]
#
# Produces:
#   fixture.png  the frozen fixture scanned end to end (4 findings, 15-point curve)
#   report.png   a saved report from examples/ rendered in the UI
#
# Requires a Chrome or Edge binary and a running `python -m ratchet serve`.
#
# Why the scan is started with curl before the browser opens: headless
# Chrome's --virtual-time-budget fast-forwards the page's own timers but does
# not wait for the *server* to finish the real work, so a capture aimed
# straight at #scan=... photographs the spinner. Starting the job first and
# then opening #job=<id> renders a finished result immediately.

set -euo pipefail

OUT="${1:-screenshots}"
BASE="${RATCHET_URL:-http://127.0.0.1:8000}"
REPORT="${RATCHET_REPORT:-sacred-fire-songs-2026-07-26-full.json}"
FIXTURE="${RATCHET_FIXTURE:-fixtures/ground-truth}"

find_browser() {
  for candidate in \
    "${CHROME:-}" \
    "/c/Program Files/Google/Chrome/Application/chrome.exe" \
    "/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" \
    "$(command -v google-chrome || true)" \
    "$(command -v chromium || true)"
  do
    [ -n "$candidate" ] && [ -x "$candidate" ] && { echo "$candidate"; return 0; }
  done
  echo "no Chrome or Edge binary found; set CHROME=/path/to/chrome" >&2
  return 1
}

BROWSER="$(find_browser)"
mkdir -p "$OUT"
# Chrome resolves a relative --screenshot path against its own working
# directory, which is not this shell's under Git Bash on Windows — the capture
# then lands somewhere else and the script looks like it silently did nothing.
OUT="$(cd "$OUT" && pwd)"
PROFILE="$(mktemp -d)"
trap 'rm -rf "$PROFILE"' EXIT

# Capture tall, then trim the dead space off the bottom. Guessing an exact
# page height breaks every time the layout changes; overshooting and trimming
# does not. The trim needs Pillow — if it is not installed the capture is kept
# as-is rather than failing, since Pillow is a convenience here and not a
# declared Ratchet dependency.
trim() {
  python - "$1" <<'PY' 2>/dev/null || true
import sys
from PIL import Image

path = sys.argv[1]
img = Image.open(path).convert("RGB")
w, h = img.size
bg = img.getpixel((w - 2, h - 2))          # page background, bottom-right
px = img.load()

def blank(y):
    return all(px[x, y] == bg for x in range(0, w, 7))

bottom = h
while bottom > 1 and blank(bottom - 1):
    bottom -= 1

bottom = min(h, bottom + 24)               # leave a little breathing room
if bottom < h:
    img.crop((0, 0, w, bottom)).save(path)
PY
}

shoot() { # name height url
  "$BROWSER" --headless=new --disable-gpu --hide-scrollbars \
    --user-data-dir="$PROFILE" \
    --window-size="1440,$2" --virtual-time-budget=25000 \
    --screenshot="$OUT/$1.png" "$3" >/dev/null 2>&1
  trim "$OUT/$1.png"
  echo "  $OUT/$1.png"
}

echo "server: $BASE"
curl -sf -m 10 "$BASE/api/health" >/dev/null || {
  echo "server not reachable — run: python -m ratchet serve" >&2; exit 1; }

echo "scanning the frozen fixture ..."
JOB=$(curl -s -m 30 -X POST "$BASE/api/scan" \
        -H "Content-Type: application/json" \
        -d "{\"target\":\"$FIXTURE\"}" |
      python -c "import sys,json;print(json.load(sys.stdin)['job_id'])")

for _ in $(seq 1 120); do
  STATUS=$(curl -s -m 10 "$BASE/api/scan/$JOB?since=9999" |
           python -c "import sys,json;print(json.load(sys.stdin)['status'])")
  [ "$STATUS" = "running" ] || break
  sleep 1
done
[ "$STATUS" = "done" ] || { echo "fixture scan ended as: $STATUS" >&2; exit 1; }

echo "capturing ..."
shoot fixture 3000 "$BASE/#job=$JOB"
shoot report  3000 "$BASE/#report=$REPORT"
