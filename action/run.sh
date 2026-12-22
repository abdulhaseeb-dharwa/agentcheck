#!/usr/bin/env bash
# Runs agentvetted for the GitHub Action. Inputs come from the environment:
# AC_BIN (default agentvetted), AC_CARD, AC_DOMAIN, AC_STRICT, AC_SCHEMA, AC_SARIF, and optionally
# GITHUB_OUTPUT. Exits with agentvetted's own exit code.
set -uo pipefail

args=(card)
case "$AC_CARD" in
  https://*) args+=("$AC_CARD") ;;
  http://*) args+=("$AC_CARD") ;; # refused by agentvetted with exit 3
  *) args+=(--file "$AC_CARD") ;;
esac
domains="${AC_DOMAIN:-}"
for d in ${domains//,/ }; do args+=(--domain "$d"); done
[ "${AC_STRICT:-false}" = "true" ] && args+=(--strict)
[ -n "${AC_SCHEMA:-}" ] && args+=(--schema "$AC_SCHEMA")
[ -n "${AC_SARIF:-}" ] && args+=(--sarif "$AC_SARIF")

"${AC_BIN:-agentvetted}" "${args[@]}"
code=$?
case "$code" in
  0) outcome=pass ;;
  1) outcome=fail ;;
  2) outcome=warn ;;
  *) outcome=error ;;
esac
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "outcome=$outcome" >> "$GITHUB_OUTPUT"
  [ -f "${AC_SARIF:-}" ] && echo "sarif=$AC_SARIF" >> "$GITHUB_OUTPUT"
fi
[ "$code" -ne 0 ] && echo "::error title=agentvetted::$AC_CARD: $outcome (exit $code)"
exit "$code"
