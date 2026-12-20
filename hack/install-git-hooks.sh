#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

for hook in .githooks/pre-commit .githooks/pre-push; do
  if [ ! -f "$hook" ]; then
    echo "error: missing hook $hook" >&2
    exit 1
  fi
  if [ ! -x "$hook" ]; then
    echo "error: hook $hook is not executable (run chmod +x $hook)" >&2
    exit 1
  fi
done

git config core.hooksPath .githooks
echo "Configured core.hooksPath=.githooks"
