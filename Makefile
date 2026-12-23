# The discovery service. Run from the repository root.
#   make test       the DS tests (deno task test in server/)
#   make check      the type check, no internal references (scripts/check-internal-refs.sh), and the push guard's test
#   make audit      deno audit against deno.lock
#   make contract   compare the contract files with polis's (contract/README.md)
#   make triggers   the pre-deploy security triggers since the last deploy (scripts/security/; FROM=, TO=)
#   make leaks      scan the whole history for secrets (gitleaks, pinned in scripts/tools)
#   make hooks      install the push guard in this checkout (scripts/hooks/pre-push): do it once per clone
#   make deploy     deploy to Fly.io through the full gate (scripts/deploy.sh; REF=<commit|tag>, default HEAD)
#
# ⛔ Never a bare `fly deploy`: it skips the tests, the audit and the image scan.

.PHONY: test check audit contract triggers leaks hooks deploy

test:
	cd server && deno task test

check:
	cd server && deno task check
	scripts/check-internal-refs.sh
	scripts/test-check-internal-refs.sh >/dev/null
	scripts/test-pre-push.sh

audit:
	cd server && deno audit

contract:
	scripts/check-contract.sh

leaks:
	@bin="$$(mktemp -d)/gitleaks"; \
	(cd scripts/tools && GOWORK=off go build -o "$$bin" github.com/zricethezav/gitleaks/v8) && \
	"$$bin" git --config .gitleaks.toml --redact --no-banner .

hooks:
	git config core.hooksPath scripts/hooks

FROM ?= $(shell git tag -l 'deploy/ds/*' | sort | tail -1)
TO ?= HEAD
triggers:
	@if [ -z "$(FROM)" ]; then echo "[i] no earlier deploy/ds/* tag here: every trigger path is new"; \
	else scripts/security/triggers.sh "$(FROM)" "$(TO)"; fi

deploy:
	@REF="$(REF)" scripts/deploy.sh
