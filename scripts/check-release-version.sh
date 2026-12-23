#!/usr/bin/env bash
# Checks that every package carries the same version, and, given a tag such
# as v1.0.0, that it is the tag's version. The release workflow runs it first.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo_version() { sed -n 's/^version = "\(.*\)"$/\1/p' "$1" | head -n 1; }
json_version() { node -p "require('./$1').version"; }

declare -A found
found[Cargo.toml]=$(cargo_version Cargo.toml)
found[bindings/python/Cargo.toml]=$(cargo_version bindings/python/Cargo.toml)
found[bindings/node/Cargo.toml]=$(cargo_version bindings/node/Cargo.toml)
for f in bindings/node/package.json bindings/node/npm/*/package.json; do
  found[$f]=$(json_version "$f")
done

want=${1:-}
want=${want#refs/tags/}
if [[ $want == v* ]]; then want=${want#v}; else want=${found[Cargo.toml]}; fi

status=0
for f in "${!found[@]}"; do
  if [[ ${found[$f]} != "$want" ]]; then
    echo "$f has version ${found[$f]}, expected $want" >&2
    status=1
  fi
done
[[ $status == 0 ]] && echo "every package is at $want"
exit $status
