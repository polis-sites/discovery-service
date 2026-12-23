#!/usr/bin/env bash
# This repository is public: nothing in it may point at material outside it that a reader cannot open.
#
#   scripts/check-internal-refs.sh            the tracked files (make check, CI on every push)
#   scripts/check-internal-refs.sh --stdin    lines on stdin (how its own test plants examples)
#
# Fails, naming the file and line, on:
#   - a ticket ID (T-123, T-123.04): the maintainer's board is private;
#   - a plans/ path, or an epic cited by name: the plans are private;
#   - an internal audit number (R18-5, DM-3, "R4 #2", "R4 final-review");
#   - the maintainer's private repository by name, or its board directory;
#   - a decision attributed to a first name rather than a handle ("Vincent, 2026-…"); write "vdibart".
# State the fact the reference stood for instead. Exceptions are listed in ALLOW below, each with its reason.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"

# <label>|<extended regex>
RULES=(
  'a ticket ID|(^|[^A-Za-z0-9_-])T-[0-9]{2,4}([.][0-9]+)*([^0-9A-Za-z_]|$)'
  'a plans/ path|(^|[^A-Za-z0-9_])plans/[A-Za-z0-9_-]'
  'an epic|[Ee][Pp][Ii][Cc][Ss]?([^A-Za-z]|$)'
  'an internal audit number|(^|[^A-Za-z0-9])(R[0-9]+-[A-Z0-9]+|DM-[0-9]+|R[0-9]+ (#[0-9]+|final-review))([^A-Za-z0-9]|$)'
  'the private repository|polis-planning|[.]backlog/'
  'a decision attributed by first name|Vincent(,| [0-9]{4}-[0-9]{2}-[0-9]{2})'
)

# <path>|<why it may contain a match>
ALLOW=(
  'scripts/check-internal-refs.sh|the rules themselves'
  'scripts/test-check-internal-refs.sh|plants one example of each rule'
)

allowed() {
  local f="$1" a
  for a in "${ALLOW[@]}"; do [ "$f" = "${a%%|*}" ] && return 0; done
  return 1
}

bad=0
scan() {  # <label> <file> : reads lines on stdin
  local label="$1" file="$2" n=0 line rule re what
  while IFS= read -r line; do
    n=$((n + 1))
    for rule in "${RULES[@]}"; do
      what="${rule%%|*}"; re="${rule#*|}"
      if [[ "$line" =~ $re ]]; then
        echo "[x] ${file}:${n}: ${what}: ${BASH_REMATCH[0]}"
        bad=1
      fi
    done
  done
}

if [ "${1:-}" = "--stdin" ]; then
  scan stdin stdin
else
  while IFS= read -r -d '' f; do
    allowed "$f" && continue
    # Text only: a binary file has no lines to cite.
    grep -Iq . "$f" 2>/dev/null || continue
    scan file "$f" < "$f"
  done < <(git ls-files -z)
fi

if [ "$bad" = 0 ]; then
  echo "[✓] no internal references"
else
  echo "[x] internal references found (above): state the fact instead, or list a real exception in ALLOW"
fi
exit "$bad"
