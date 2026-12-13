#!/usr/bin/env bash
# Create a disposable demo repository for the AgentID git enforcement demo.
# Idempotent: wipes and recreates so every recording starts from a clean state.
set -euo pipefail

REPO="${1:-/tmp/agentid-demo/demo-repo}"

rm -rf "$REPO"
mkdir -p "$REPO/docs" "$REPO/src"

git -C "$REPO" init -q -b main
git -C "$REPO" config user.email "dev@example.com"
git -C "$REPO" config user.name "Demo Dev"

echo "# Demo Repo" > "$REPO/docs/README.md"
echo "SECRET_KEY=do-not-touch" > "$REPO/src/config.py"
git -C "$REPO" add .
git -C "$REPO" commit -q -m "init demo repo"

# A second commit so `git_diff HEAD~1` has something to show.
echo "## Usage" >> "$REPO/docs/README.md"
git -C "$REPO" add .
git -C "$REPO" commit -q -m "docs: add usage section"

echo "Demo repo ready at $REPO"
