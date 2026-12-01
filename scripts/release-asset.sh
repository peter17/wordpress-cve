#!/usr/bin/env bash
# Publish files as assets of a GitHub release, replacing existing assets with (almost) no
# window where they are missing: each file is uploaded as "<name>.new", then the old asset
# is deleted and the new one renamed.
#
# Usage: release-asset.sh <tag> <title> <notes> <file>...
# Needs `gh` with GH_TOKEN (contents: write) and GH_REPO or a GitHub remote.
set -euo pipefail

tag=$1 title=$2 notes=$3
shift 3
repo=${GH_REPO:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}

gh release view "$tag" >/dev/null 2>&1 ||
  gh release create "$tag" --latest=false --prerelease --title "$title" --notes "$notes"

staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

for file in "$@"; do
  name=$(basename "$file")
  cp "$file" "$staging/$name.new"
  gh release upload "$tag" "$staging/$name.new" --clobber
  assets=$(gh api "repos/$repo/releases/tags/$tag" --jq '.assets[] | "\(.id) \(.name)"')
  old_id=$(awk -v n="$name" '$2 == n {print $1}' <<<"$assets")
  new_id=$(awk -v n="$name.new" '$2 == n {print $1}' <<<"$assets")
  if [ -n "$old_id" ]; then
    gh api -X DELETE "repos/$repo/releases/assets/$old_id" >/dev/null
  fi
  gh api -X PATCH "repos/$repo/releases/assets/$new_id" -f name="$name" >/dev/null
  echo "Published $name to release $tag"
done
