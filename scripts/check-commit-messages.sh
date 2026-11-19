#!/usr/bin/env bash
# Validates Conventional Commits between two revisions.
# Usage: scripts/check-commit-messages.sh <base> <head>
set -euo pipefail

base="${1:-}"
head="${2:-}"

if [[ -z "$base" || -z "$head" ]]; then
  echo "usage: $0 <base> <head>" >&2
  exit 2
fi

pattern='^(feat|fix|refactor|perf|test|docs|build|ci|chore|security|revert)(\([a-z0-9-]+\))?!?: [a-z].*$'
status=0

while IFS= read -r message; do
  [[ -z "$message" ]] && continue
  if [[ ${#message} -gt 100 ]]; then
    echo "too long: $message" >&2
    status=1
  fi
  if [[ ! "$message" =~ $pattern ]]; then
    echo "not a Conventional Commit: $message" >&2
    status=1
  fi
done < <(git log --format=%s "$base..$head")

if [[ $status -ne 0 ]]; then
  echo "" >&2
  echo "Use <type>(<scope>): <description>; see AGENTS.md." >&2
fi

exit $status
