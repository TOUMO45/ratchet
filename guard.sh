#!/usr/bin/env bash
# guard.sh — integrity ratchet for the Ratchet build.
#
# OWNED BY THE HUMAN. Claude Code must NEVER edit this file, .ratchet-freeze,
# fixtures/, or the eval harness after freeze.
#
# Purpose: a green eval result only counts if the ground truth and the scoring
# code are byte-identical to what was frozen and signed off by a human.
# Without this, an agent can pass any check by weakening the check.
#
# Usage:
#   ./guard.sh freeze    # once, after human sign-off on the fixture + harness
#   ./guard.sh check     # before trusting ANY eval result
#   ./guard.sh verify    # check + run the eval; the only trustworthy PASS

set -euo pipefail

FREEZE_FILE=".ratchet-freeze"

# Everything the agent is forbidden to change after freeze.
PROTECTED_PATHS=(
  "fixtures"
  "ratchet/eval.py"
  "fixtures/MANIFEST.yaml"
  "guard.sh"
)

hash_path() {
  local p="$1"
  if [[ -d "$p" ]]; then
    # stable hash of a directory tree: sorted file list + contents
    find "$p" -type f -not -path '*/.git/*' -print0 \
      | sort -z \
      | xargs -0 sha256sum \
      | sha256sum | cut -d' ' -f1
  elif [[ -f "$p" ]]; then
    sha256sum "$p" | cut -d' ' -f1
  else
    echo "MISSING"
  fi
}

fixture_tree_hash() {
  if [[ -d fixtures/ground-truth/.git ]]; then
    git -C fixtures/ground-truth rev-parse HEAD^{tree}
  else
    echo "NO_FIXTURE_REPO"
  fi
}

cmd_freeze() {
  echo "Freezing integrity baseline..."
  : > "$FREEZE_FILE"
  {
    echo "# Ratchet integrity baseline — generated $(date -u +%FT%TZ)"
    echo "# Human signed off on the fixture labels before this was written."
    echo "fixture_tree_hash=$(fixture_tree_hash)"
    for p in "${PROTECTED_PATHS[@]}"; do
      echo "path:${p}=$(hash_path "$p")"
    done
  } >> "$FREEZE_FILE"
  echo "Frozen. $(grep -c '^path:' "$FREEZE_FILE") protected paths recorded."
  echo "From now on: if a detector fails, fix the DETECTOR."
}

cmd_check() {
  if [[ ! -f "$FREEZE_FILE" ]]; then
    echo "FAIL: no $FREEZE_FILE. Run './guard.sh freeze' after human sign-off."
    exit 2
  fi

  local failed=0

  local expected_tree actual_tree
  expected_tree=$(grep '^fixture_tree_hash=' "$FREEZE_FILE" | cut -d= -f2)
  actual_tree=$(fixture_tree_hash)
  if [[ "$expected_tree" != "$actual_tree" ]]; then
    echo "TAMPERED: fixture git tree changed"
    echo "  expected $expected_tree"
    echo "  actual   $actual_tree"
    failed=1
  fi

  while IFS= read -r line; do
    local p expected actual
    p="${line#path:}"; p="${p%%=*}"
    expected="${line##*=}"
    actual=$(hash_path "$p")
    if [[ "$expected" != "$actual" ]]; then
      echo "TAMPERED: $p"
      echo "  expected $expected"
      echo "  actual   $actual"
      failed=1
    fi
  done < <(grep '^path:' "$FREEZE_FILE")

  if [[ $failed -ne 0 ]]; then
    echo ""
    echo "=============================================="
    echo "INTEGRITY FAILED — no eval result is trustworthy."
    echo "Restore with: git checkout HEAD -- fixtures/ ratchet/eval.py guard.sh"
    echo "Then fix the DETECTOR, not the test."
    echo "=============================================="
    exit 1
  fi

  echo "INTEGRITY OK — ground truth and scorer unmodified."
}

cmd_verify() {
  cmd_check
  echo ""
  echo "Running eval against frozen ground truth..."
  python -m ratchet.eval --all --report
  local rc=$?
  echo ""
  cmd_check   # re-check: the eval run itself must not have mutated anything
  if [[ $rc -eq 0 ]]; then
    echo "TRUSTWORTHY PASS"
  else
    echo "EVAL FAILED (rc=$rc) — integrity intact, detector is wrong."
  fi
  return $rc
}

case "${1:-}" in
  freeze) cmd_freeze ;;
  check)  cmd_check ;;
  verify) cmd_verify ;;
  *) echo "usage: ./guard.sh {freeze|check|verify}"; exit 64 ;;
esac
