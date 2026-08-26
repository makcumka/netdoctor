#!/usr/bin/env bash
set -euo pipefail

# VERSION can explicitly override Git-derived versioning for reproducible/package builds.
if [[ -n ${VERSION:-} ]]; then
  printf '%s\n' "$VERSION"
  exit 0
fi

if ! git rev-parse --git-dir >/dev/null 2>&1; then
  printf '0.0.0-dev\n'
  exit 0
fi

exact=$(git describe --tags --exact-match --match 'v[0-9]*.[0-9]*.[0-9]*' HEAD 2>/dev/null || true)
if [[ -n $exact ]]; then
  printf '%s\n' "${exact#v}"
  exit 0
fi

latest=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' HEAD 2>/dev/null || true)
short=$(git rev-parse --short HEAD 2>/dev/null || printf unknown)
if [[ -z $latest ]]; then
  printf '0.0.0-dev+g%s\n' "$short"
  exit 0
fi

base=${latest#v}
count=$(git rev-list --count "$latest"..HEAD 2>/dev/null || printf 0)
printf '%s+dev.%s.g%s\n' "$base" "$count" "$short"
