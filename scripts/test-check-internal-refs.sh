#!/usr/bin/env bash
# The internal-reference check refuses one planted example of each rule, and passes a line that only looks close.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
fail=0
refuses() {  # <what> <line>
  if printf '%s\n' "$2" | scripts/check-internal-refs.sh --stdin >/dev/null; then
    echo "[x] not refused: $1 ($2)"; fail=1
  else
    echo "[✓] refused: $1"
  fi
}
passes() {  # <what> <line>
  if printf '%s\n' "$2" | scripts/check-internal-refs.sh --stdin >/dev/null; then
    echo "[✓] passed: $1"
  else
    echo "[x] refused, but should pass: $1 ($2)"; fail=1
  fi
}
refuses 'a ticket ID'                  '// see T-834 for why'
refuses 'a subtask ID'                 '// fixed in T-834.10'
refuses 'a plans/ path'                '// plans/ds-repo-split.md says so'
refuses 'an epic'                      '// since epic 46'
refuses 'an audit number'              '// R20-C-F1: freshness first'
refuses 'a DM audit number'            '// DM-3 hardening'
refuses 'a numbered review item'       '// R4 #2'
refuses 'the private repository'       'LOCAL=../polis-planning'
refuses 'the board'                    'see .backlog/tasks'
refuses 'a first-name decision'        '// (Vincent, 2026-11-20: blessings are the author alone)'
passes  'a decision by handle'         '// (vdibart, 2026-11-20: blessings are the author alone)'
passes  'a T-shaped word'              'const T = 3; // T-shirt sizes, T-rex'
passes  'an RFC number'                '// RFC 8785 sorts keys; we do not'
passes  'an ordinary path'             'server/src/index.ts'
exit "$fail"
