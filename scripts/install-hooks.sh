#!/bin/sh
# Enable the repository's git hooks: secret check on every commit and push.
#   pre-commit -> scripts/check-secrets.sh --staged
#   pre-push   -> scripts/check-secrets.sh --all
# Undo with: git config --unset core.hooksPath
set -e
top=$(git rev-parse --show-toplevel)
cd "$top"
chmod +x .githooks/pre-commit .githooks/pre-push scripts/check-secrets.sh
git config core.hooksPath .githooks
echo "Secret check enabled for git commit and git push (.githooks)."
echo "Check what git status shows at any time:  scripts/check-secrets.sh --status"
