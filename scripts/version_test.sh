#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
git init -q
git config user.name test
git config user.email test@example.invalid
mkdir scripts
cp "$ROOT/scripts/version.sh" "$ROOT/scripts/next-version.sh" scripts/
chmod +x scripts/*.sh

commit() {
  local message=$1
  printf '%s\n' "$message" >> history.txt
  git add history.txt scripts
  git commit -q -m "$message"
}

commit 'chore: initial'
git tag -a v1.2.3 -m v1.2.3
[[ $(./scripts/version.sh) == 1.2.3 ]]

commit 'chore: docs only'
[[ $(./scripts/version.sh) == 1.2.3+dev.1.g* ]]
set +e
./scripts/next-version.sh >/dev/null 2>&1
rc=$?
set -e
[[ $rc -eq 3 ]]

commit 'fix: repair probe timeout'
[[ $(./scripts/next-version.sh) == v1.2.4 ]]
git tag -a v1.2.4 -m v1.2.4

commit 'feat: add measurement mode'
[[ $(./scripts/next-version.sh) == v1.3.0 ]]
git tag -a v1.3.0 -m v1.3.0

commit 'refactor!: change public schema'
[[ $(./scripts/next-version.sh) == v2.0.0 ]]

echo 'versioning scripts: PASS'
