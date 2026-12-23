#!/usr/bin/env bash
# Deploy the discovery service to Fly.io (app polis-ds), from a clean checkout of a commit.
#   scripts/deploy.sh              deploys HEAD
#   REF=<commit|tag> scripts/deploy.sh
#
# ⛔ Never a bare `fly deploy`: it skips every gate below. This script is the one way to deploy.
# First it prints the pre-deploy security triggers the range since the last deploy touches (it informs, it does
# not refuse). Then the gate, in order, each refusing the deploy:
#   0. the contract files agree with polis's (contract/README.md);
#   1. deno audit against deno.lock (a known vulnerability in a dependency);
#   2. the DS tests (deno task test), in the clean checkout;
#   3. the image is BUILT and pushed first, scanned with Grype (pinned in scripts/tools/go.mod), and only that
#      same image is deployed. Scanning the Dockerfile's base would miss what the build adds, and building
#      twice would deploy bytes nobody scanned.
# A rollback past a refusing gate: SECURITY_GATE_OVERRIDE="<why>" (printed, never silent).
#
# /health tells every caller what runs: `version` is version.txt at the deployed commit, and `source` the git
# TREE hash of core/, schema/ and server/ (server/src/health.ts). An identical folder has the same tree hash
# in any repository, so anyone with the source can check it.
# Tags the deployed commit deploy/ds/<UTC date>-<sha>. Runs from the operator's machine with their own flyctl
# login; no Fly token is stored anywhere in this repository or its CI.
set -euo pipefail

REPO="$(git rev-parse --show-toplevel)"
cd "$REPO"
REF="${REF:-HEAD}"
SHA="$(git rev-parse --verify "${REF}^{commit}")"
SHORT="$(git rev-parse --short "$SHA")"
VERSION="$(git show "$SHA:version.txt" | tr -d '[:space:]')"
LABEL="deploy-${SHORT}-$(date -u +%Y%m%d%H%M%S)"

if ! git diff --quiet HEAD -- || [ -n "$(git ls-files --others --exclude-standard)" ]; then
  echo "[i] The working folder has uncommitted changes. They are NOT deployed; building ${REF} (${SHORT})."
fi
[ "$SHA" = "$(git rev-parse HEAD)" ] || echo "[i] Deploying ${REF} (${SHORT}), which is not HEAD."

for tool in deno fly go; do
  command -v "$tool" >/dev/null 2>&1 || { echo "[x] $tool is not installed; refusing the deploy"; exit 1; }
done

WT="$(mktemp -d "${TMPDIR:-/tmp}/polis-ds-deploy-XXXXXX")/src"
cleanup() { git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1 || true; rm -rf "$(dirname "$WT")"; }
trap cleanup EXIT INT TERM HUP
git worktree add --detach "$WT" "$SHA" >/dev/null
echo "=== discovery service ${VERSION} from ${SHORT} ==="

refused() {
  if [ -n "${SECURITY_GATE_OVERRIDE:-}" ]; then
    echo "[!] SECURITY GATE OVERRIDDEN for ${SHORT}: ${SECURITY_GATE_OVERRIDE}"; return 0
  fi
  echo "[x] $1; refusing ${REF} (${SHORT}). Fix it, or set SECURITY_GATE_OVERRIDE=\"<why>\" for a rollback"
  exit 1
}

# Not a gate: which paths on the pre-deploy security checklist's trigger list this deploy touches since the last
# one (scripts/security/deploy-triggers.txt). "none" means the checklist does not apply; anything else means run
# it, for what is printed, before going on.
LAST="$(git tag -l 'deploy/ds/*' | sort | tail -1)"
if [ -z "$LAST" ]; then
  echo "[i] no earlier deploy/ds/* tag: every trigger path is new"
else
  echo "[i] pre-deploy security triggers since ${LAST}:"
  scripts/security/triggers.sh "$LAST" "$SHA"
fi

echo "[0/5] contract with polis (scripts/check-contract.sh)"
# Against the polis checkout beside this one when there is one (what polis's code expects now), else the
# public repository. A difference refuses the deploy: the other side would read bytes it does not expect.
(cd "$WT" && POLIS_REPO="${POLIS_REPO:-$REPO/../polis}" scripts/check-contract.sh) \
  || { echo "[x] the contract files differ from polis's; refusing the deploy"; exit 1; }

echo "[1/5] deno audit"
(cd "$WT/server" && deno audit) || refused "deno audit reported a vulnerability or could not run"

echo "[2/5] DS tests"
(cd "$WT/server" && deno task test) || { echo "[x] the DS tests failed in ${SHORT}; refusing the deploy"; exit 1; }

echo "[3/5] image build and push"
TREES="core=$(git rev-parse "${SHA}:core"),schema=$(git rev-parse "${SHA}:schema"),server=$(git rev-parse "${SHA}:server")"
echo "[i] source trees: ${TREES}"
(cd "$WT" && fly deploy --build-only --push --config server/fly.toml --dockerfile server/Dockerfile \
   --build-arg "DS_BUILD_VERSION=${VERSION}" --build-arg "DS_SOURCE_TREES=${TREES}" \
   --image-label "$LABEL") || { echo "[x] the image did not build"; exit 1; }
IMAGE="registry.fly.io/polis-ds:${LABEL}"

echo "[4/5] image scan (Grype)"
bin="$(dirname "$WT")/grype"
if (cd "$WT/scripts/tools" && GOWORK=off go build -o "$bin" github.com/anchore/grype/cmd/grype); then
  # Fly's registry takes the operator's own fly token, handed to Grype in its environment only.
  auth=(GRYPE_REGISTRY_AUTH_AUTHORITY=registry.fly.io GRYPE_REGISTRY_AUTH_USERNAME=x
        "GRYPE_REGISTRY_AUTH_PASSWORD=$(fly auth token 2>/dev/null)")
  env "${auth[@]}" GRYPE_CHECK_FOR_APP_UPDATE=false "$bin" "registry:$IMAGE" -q -o table || true
  if env "${auth[@]}" GRYPE_CHECK_FOR_APP_UPDATE=false "$bin" "registry:$IMAGE" -q -o table \
       --only-fixed --fail-on high >/dev/null 2>&1; then
    echo "[i] image: no High or Critical with a fix available"
  else
    refused "the image has a High or Critical with a fix available (above), or could not be scanned"
  fi
else
  refused "could not build the pinned Grype from scripts/tools"
fi

echo "[5/5] deploy that image"
(cd "$WT" && fly deploy --config server/fly.toml --image "$IMAGE")

tag="deploy/ds/$(date -u +%Y%m%d-%H%M)-${SHORT}"
git -C "$REPO" tag "$tag" "$SHA"
echo "[✓] deployed ${VERSION} (${SHORT}); tagged ${tag}"
echo "[i] check: curl -s https://ds.polis.pub/health"
