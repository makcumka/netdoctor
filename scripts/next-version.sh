#!/usr/bin/env bash
set -euo pipefail

# Prints the next semantic version tag implied by Conventional Commits since the
# latest vMAJOR.MINOR.PATCH tag. Exit 3 means "no release-worthy commits".
# Rules: breaking change -> major, feat -> minor, fix/perf -> patch.

latest=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' HEAD 2>/dev/null || true)
if [[ -z $latest ]]; then
  latest=v0.0.0
  range=HEAD
else
  range="$latest..HEAD"
fi

mapfile -t commits < <(git rev-list --reverse "$range")
if (( ${#commits[@]} == 0 )); then
  echo "No commits since $latest" >&2
  exit 3
fi

bump=none
for sha in "${commits[@]}"; do
  subject=$(git show -s --format=%s "$sha")
  body=$(git show -s --format=%B "$sha")
  if grep -Eq '^[[:alnum:]_-]+(\([^)]*\))?!:' <<<"$subject" || grep -Eq '^BREAKING[ -]CHANGE:' <<<"$body"; then
    bump=major
    break
  fi
  if grep -Eq '^feat(\([^)]*\))?:' <<<"$subject"; then
    bump=minor
  elif [[ $bump == none ]] && grep -Eq '^(fix|perf)(\([^)]*\))?:' <<<"$subject"; then
    bump=patch
  fi
done

if [[ $bump == none ]]; then
  echo "No release-worthy Conventional Commits since $latest" >&2
  exit 3
fi

version=${latest#v}
IFS=. read -r major minor patch <<<"$version"
case "$bump" in
  major) ((major+=1)); minor=0; patch=0 ;;
  minor) ((minor+=1)); patch=0 ;;
  patch) ((patch+=1)) ;;
esac
printf 'v%d.%d.%d\n' "$major" "$minor" "$patch"
