#!/usr/bin/env bash
# Recreates fixtures/ground-truth/ from the tracked bundle.
set -euo pipefail
git clone fixtures/ground-truth.bundle fixtures/ground-truth
