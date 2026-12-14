#!/usr/bin/env bash
# Fails if any Rust source file is longer than MAX_LINES (default 150).
set -euo pipefail
max="${MAX_LINES:-150}"
status=0
while IFS= read -r -d '' file; do
  lines=$(wc -l < "$file")
  if [ "$lines" -gt "$max" ]; then
    echo "::error file=$file::$file has $lines lines (limit $max)"
    status=1
  fi
done < <(find . -name '*.rs' -not -path './target/*' -not -path './fuzz/target/*' -print0)
if [ "$status" -eq 0 ]; then echo "All .rs files are within $max lines."; fi
exit "$status"
