#!/usr/bin/env bash
# Checks the tree for the names listed in $PRIVATE_NAMES (one case-insensitive fixed string per line), in file
# contents and in file paths. Prints only file:line for each hit (a path that is itself private is reported by its
# position in `git ls-files`), never a pattern or the matched text, because CI logs on a public repo are public.
# Skips with a warning when $PRIVATE_NAMES is empty. Any error fails the check rather than passing it.
set -euo pipefail

if [ -z "${PRIVATE_NAMES:-}" ] || [ -z "${PRIVATE_NAMES//[[:space:]]/}" ]; then
  echo "::warning::The PRIVATE_NAMES secret isn't set, so the check for private names was skipped."
  exit 0
fi

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/private-names.XXXXXX")"
trap 'rm -rf "$work"' EXIT
list="$work/patterns"

# Trim each line and drop empty ones: an empty pattern would match every line.
printf '%s\n' "$PRIVATE_NAMES" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | { grep -v '^$' || true; } > "$list"
unset PRIVATE_NAMES
if [ ! -s "$list" ]; then
  echo "::warning::The PRIVATE_NAMES secret has no patterns, so the check for private names was skipped."
  exit 0
fi
echo "Checking the tree against $(wc -l < "$list" | tr -d ' ') patterns."

# git grep exits 1 when nothing matches and 2 or more on an error. Errors stop the check without printing stderr.
search() {
  local rc=0
  "$@" 2> /dev/null || rc=$?
  if [ "$rc" -gt 1 ]; then
    echo "::error::The search failed (exit $rc)."
    exit "$rc"
  fi
}

failed=0

# File paths.
git ls-files > "$work/paths"
search git -C "$work" grep --no-index -h -n -i -I -F -f "$list" -- paths > "$work/path-hits"
declare -A private_path=()
while IFS= read -r n; do
  private_path["$(sed -n "${n}p" "$work/paths")"]=1
  echo "::error::A private name appears in a file path: entry $n of 'git ls-files'."
  failed=1
done < <(cut -d: -f1 "$work/path-hits")

# File contents.
search git grep -n -i -I -F -f "$list" -- . > "$work/hits"
while IFS= read -r hit; do
  file="${hit%%:*}"
  line="${hit#*:}"
  if [ -n "${private_path[$file]:-}" ]; then
    echo "A private name appears on line $line of a file whose path is also private (reported above)."
  else
    echo "::error file=$file,line=$line::A private name appears here."
    echo "$file:$line"
  fi
  failed=1
done < <(cut -d: -f1,2 "$work/hits")

if [ "$failed" -ne 0 ]; then
  echo "Private names found. Replace them with example names (example.com, DC=example,DC=com, 192.0.2.x and so on)."
  exit 1
fi
echo "No private names found."
