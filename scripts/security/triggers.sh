#!/usr/bin/env bash
# Which pre-deploy security triggers a range of commits touches.
#
#   scripts/security/triggers.sh <from> <to>     e.g. the last deploy/ds/* tag and the SHA being deployed
#
# Prints each changed file that matches scripts/security/deploy-triggers.txt, with the reason, and any direct
# dependency added or replaced (an import specifier in the source). Exit 0 always: this informs the deploy, the checklist
# decides. Prints "none" when nothing matches.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)"
FROM="${1:?usage: $0 <from> <to>}"
TO="${2:?usage: $0 <from> <to>}"

hits=0
mapfile -t changed < <(git -C "$REPO" diff --name-only "$FROM" "$TO")
while read -r pattern reason; do
    case "$pattern" in ""|\#*) continue ;; esac
    for f in "${changed[@]}"; do
        # shellcheck disable=SC2053 # $pattern is a glob on purpose
        if [[ "$f" == "$pattern"* || "$f" == $pattern ]]; then
            printf '  %-44s %s\n' "$f" "($reason)"
            hits=$((hits + 1))
        fi
    done
done < "$HERE/deploy-triggers.txt"

# A direct dependency added or replaced. The DS imports its dependencies by specifier in its source (a URL,
# npm: or jsr:), pinned in server/deno.lock; compare the SETS of specifiers at each end, so an import merely
# moved between files is not reported.
direct() {  # <ref>
    git -C "$REPO" grep -ohE "(https://[^'\"]+|npm:[^'\"]+|jsr:[^'\"]+)" "$1" -- '*.ts' 2>/dev/null \
        | grep -E '\.(ts|js|mjs)$|^(npm|jsr):' | sort -u
}
new=$(comm -13 <(direct "$FROM") <(direct "$TO"))
if [ -n "$new" ]; then
    echo "  direct dependency added or changed (the checklist's dependency intake applies):"
    sed 's|^|    |' <<<"$new"
    hits=$((hits + 1))
fi
[ "$hits" = 0 ] && echo "  none"

# An entry that names nothing in the tree being deployed protects nothing: say so, so a rename cannot quietly
# take a path off the list.
mapfile -t tracked < <(git -C "$REPO" ls-tree -r --name-only "$TO")
while read -r pattern _; do
    case "$pattern" in ""|\#*) continue ;; esac
    found=0
    for f in "${tracked[@]}"; do
        # shellcheck disable=SC2053
        if [[ "$f" == "$pattern"* || "$f" == $pattern ]]; then found=1; break; fi
    done
    [ "$found" = 1 ] || echo "  [!] the trigger list names ${pattern}, which is not in ${TO}: fix the entry"
done < "$HERE/deploy-triggers.txt"
exit 0
