#!/usr/bin/env bash
# Bun's per-test timer cannot interrupt a blocked synchronous subprocess.
# Keep a separate wall clock and an unambiguous log boundary for each file.
set -euo pipefail
shopt -s globstar nullglob
matches=(./scripts/__tests__/**/*{.test,.spec,_test,_spec}.{ts,tsx,js,jsx,mjs,cjs,mts,cts})
# Like Bun discovery: globstar already skips dot-directories, so also skip node_modules.
files=()
for file in "${matches[@]}"; do
  [[ $file == */node_modules/* ]] || files+=("$file")
done
if (( ${#files[@]} == 0 )); then
  echo '::error::No scripts tests found'
  exit 1
fi

# Inventory checks must observe the same expansion the loop executes.
if [[ ${1:-} == --list ]]; then
  printf '%s\0' "${files[@]}"
  exit 0
fi

failed=0
for file in "${files[@]}"; do
  echo "::group::$file started $(date -u +%FT%TZ)"
  if timeout --kill-after=10 300 bun test --isolate --timeout 30000 "$file"; then
    echo "PASS $file"
  else
    status=$?
    failed=1
    case $status in
      124|137) reason='timeout or kill' ;;
      *) reason='test failure' ;;
    esac
    echo "::error file=$file::$file: $reason (exit $status)"
  fi
  echo '::endgroup::'
done
exit "$failed"
