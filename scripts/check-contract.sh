#!/usr/bin/env bash
# Compare this repository's contract files with polis's copies (contract/README.md).
#   scripts/check-contract.sh            a local polis checkout if there is one, else the public repo's main
#   POLIS_REPO=<dir> scripts/check-contract.sh
#   CONTRACT_SOURCE=public scripts/check-contract.sh   always the public repo
# Exit 1 on any difference. A file polis has not published yet is reported, and is a difference only locally.
set -euo pipefail
cd "$(dirname "$0")/.."

PUBLIC="https://raw.githubusercontent.com/polis-sites/polis/main"
LOCAL="${POLIS_REPO:-../polis}"
SOURCE="${CONTRACT_SOURCE:-}"
if [ -z "$SOURCE" ]; then
  if [ -d "$LOCAL/docs/general/reference" ]; then SOURCE=local; else SOURCE=public; fi
fi

pairs=(
  "contract/pql-golden.jsonl docs/general/reference/pql-golden.jsonl"
  "contract/pql-vocabulary.json docs/general/reference/pql-vocabulary.json"
  "contract/signed-artifacts.json docs/signet/spec/test-vectors.json"
)
for f in core/contract-fixtures/*.json; do
  pairs+=("$f docs/general/reference/contract/$(basename "$f")")
done

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
bad=0; missing=0
for pair in "${pairs[@]}"; do
  ours="${pair%% *}"; theirs="${pair##* }"
  got="$tmp/$(basename "$theirs")"
  if [ "$SOURCE" = local ]; then
    src="$LOCAL/$theirs"
    if [ ! -f "$src" ]; then
      echo "[x] $theirs: not in $LOCAL"; bad=1; continue
    fi
    cp "$src" "$got"
  else
    code="$(curl -sS -o "$got" -w '%{http_code}' "$PUBLIC/$theirs" || echo 000)"
    if [ "$code" = 404 ]; then
      echo "[i] $theirs: not published in polis yet"; missing=1; continue
    elif [ "$code" != 200 ]; then
      echo "[x] $theirs: fetch failed (HTTP $code)"; bad=1; continue
    fi
  fi
  if cmp -s "$ours" "$got"; then
    echo "[✓] $ours"
  else
    echo "[x] $ours differs from polis's $theirs"; bad=1
  fi
done

echo "(compared against: $SOURCE)"
[ "$missing" = 1 ] && echo "[i] some files are not published in polis yet; they are compared once they are"
exit "$bad"
