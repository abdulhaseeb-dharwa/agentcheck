#!/usr/bin/env bash
# Fails if any Rust, TypeScript, JavaScript or Python source file is longer
# than MAX_LINES (default 150).
set -euo pipefail
max="${MAX_LINES:-150}"
status=0
while IFS= read -r -d '' file; do
  lines=$(wc -l < "$file")
  if [ "$lines" -gt "$max" ]; then
    echo "::error file=$file::$file has $lines lines (limit $max)"
    status=1
  fi
done < <(find . \( -name '*.rs' -o -name '*.ts' -o -name '*.js' -o -name '*.mjs' -o -name '*.py' \) \
  -not -path '*/target/*' -not -path '*/.venv/*' -not -path '*/node_modules/*' \
  -not -path '*/dist/*' -not -path '*/dist-test/*' -not -path './web/pkg/*' -print0)
if [ "$status" -eq 0 ]; then echo "All source files are within $max lines."; fi
exit "$status"
