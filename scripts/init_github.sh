#!/usr/bin/env bash
set -euo pipefail

REPO_NAME="${1:-iot-secure-vault-auth}"
VISIBILITY="${2:---private}" # pass --public for a public repo

git init -b main
git add .
git commit -m "chore: initial project skeleton (shared, Block A, Block B)"

if command -v gh >/dev/null 2>&1; then
  gh repo create "$REPO_NAME" "$VISIBILITY" --source=. --remote=origin --push
  echo "Repository created and pushed via GitHub CLI."
else
  echo "GitHub CLI (gh) not found."
  echo "Create an empty repo on github.com, then run:"
  echo "  git remote add origin https://github.com/<USER>/$REPO_NAME.git"
  echo "  git push -u origin main"
fi
