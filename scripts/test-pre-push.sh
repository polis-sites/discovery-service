#!/usr/bin/env bash
# The push guard (scripts/hooks/pre-push) refuses each thing it is for, through a real `git push` to a throwaway
# remote, and lets an ordinary commit through. The planted examples are put together here, so this file holds none.
set -uo pipefail
root="$(git rev-parse --show-toplevel)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
git init -q --bare "$tmp/polis-sites/discovery-service.git"
git clone -q "file://$tmp/polis-sites/discovery-service.git" "$tmp/work" 2>/dev/null
cd "$tmp/work" || exit 1
git config user.name test; git config user.email test@example.org; git config commit.gpgsign false
git checkout -q -b main
mkdir -p scripts
cp -r "$root/scripts/hooks" "$root/scripts/tools" "$root/scripts/check-internal-refs.sh" "$root/scripts/test-check-internal-refs.sh" scripts/
cp "$root/.gitleaks.toml" .
git config core.hooksPath scripts/hooks
git add -A && git commit -q -m 'The start'

pushes() {  # <what> <git push arguments>
  local what="$1"; shift
  if git push -q origin "$@" >"$tmp/out" 2>&1; then echo "[✓] pushed: $what"
  else echo "[x] refused, but should go: $what"; sed 's/^/    /' "$tmp/out"; fail=1; fi
}
refused() {  # <what> <the reason it must give> <git push arguments>
  local what="$1" why="$2"; shift 2
  if git push -q origin "$@" >"$tmp/out" 2>&1; then echo "[x] NOT refused: $what"; fail=1
  elif ! grep -q "$why" "$tmp/out"; then echo "[x] refused for another reason: $what"; sed 's/^/    /' "$tmp/out"; fail=1
  else echo "[✓] refused: $what"; fi
}
undo() { git reset -q --hard origin/main; }
ticket="T-$((800 + 34))"
token="ghp_$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 36)"

pushes  'a first push of clean files' main
echo 'fine' > a.txt; git add a.txt; git commit -q -m 'An ordinary change'
pushes  'an ordinary commit' main

echo "see $ticket" > b.txt; git add b.txt; git commit -q -m 'A change'
refused 'an internal reference in a file' 'a line added by' main
git rm -q b.txt; git commit -q -m 'Take it out again'
refused 'one that a later commit took out' 'a line added by' main
undo
git commit -q --allow-empty -m "Fix it ($ticket)"
refused 'an internal reference in a commit message' 'a commit message' main
undo
echo "token = \"$token\"" > c.txt; git add c.txt; git commit -q -m 'A change'
refused 'a credential' 'gitleaks found' main
if grep -q "$token" "$tmp/out"; then echo '[x] the credential was printed'; fail=1; fi
refused 'a credential on a new branch' 'gitleaks found' main:other
undo
git tag deploy/ds/20260101-0000-abcdef0
refused 'a deploy tag' 'is a deploy tag' deploy/ds/20260101-0000-abcdef0
refused 'a deploy tag among all tags' 'is a deploy tag' --tags
git tag -d deploy/ds/20260101-0000-abcdef0 >/dev/null
git tag -a v1 -m "Release ($ticket)"
refused "an internal reference in a tag's message" 'the message of' v1
git tag -d v1 >/dev/null; git tag -a v1 -m 'Release 1'
pushes  'a release tag' v1
git config polis.privateHistory true
git commit -q --allow-empty -m 'An ordinary change'
refused 'anything, from the checkout with the private history' 'history from before publication' main
git remote set-url origin "file://$tmp/polis-sites/discovery-service-private.git"
git init -q --bare "$tmp/polis-sites/discovery-service-private.git"
pushes  'the same, to the private repository' main
exit "$fail"
