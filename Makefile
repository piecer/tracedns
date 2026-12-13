PYTHON ?= $(if $(VIRTUAL_ENV),$(VIRTUAL_ENV)/bin/python3,$(if $(wildcard .venv/bin/python),.venv/bin/python,python3))
PIP := $(PYTHON) -m pip
RUFF ?= $(shell command -v ruff 2>/dev/null || true)

.PHONY: install install-dev test test-fast test-integration security-regression botnet-coverage run lint maintainability e2e

install:
	$(PIP) install -r requirements.txt

install-dev:
	$(PIP) install -r requirements.txt -r requirements-dev.txt

test:
	$(PYTHON) -m pytest -q tests

# A local, Python-only feedback loop. Explicit files avoid even importing the
# browser/server fixtures. New tests stay in the remainder and the full suite.
FAST_TESTS := tests/test_a_decoder.py tests/test_access_policy.py \
	tests/test_dns_record_types.py tests/test_ens_decoder.py \
	tests/test_ens_sha256_hmac_xor.py tests/test_ens_static_mapping.py \
	tests/test_history_retention.py tests/test_local_ai_contracts.py \
	tests/test_local_ai_decoder_input.py tests/test_regex_safety.py \
	tests/test_relationship_boolean.py tests/test_request_limits.py \
	tests/test_txt_decoder.py tests/test_txt_decoder_btea.py

test-fast:
	$(PYTHON) -m pytest -q $(FAST_TESTS)

test-integration:
	$(PYTHON) -m pytest -q tests $(addprefix --ignore=,$(FAST_TESTS))

# Replay version-controlled evidence only: no live DNS/RPC/MISP/Teams required.
# CI executes this inside scripts/ci/loopback_only.sh to enforce that boundary.
security-regression:
	$(PYTHON) -m pytest -v -ra \
		tests/test_ens_decoder.py tests/test_ens_static_mapping.py \
		tests/test_ens_sha256_hmac_xor.py tests/test_ens_authenticated_integration.py \
		tests/test_dht_protocol_regressions.py tests/test_dht_monitor.py \
		tests/test_dht_state_regressions.py tests/test_ip_removal_grace.py \
		tests/test_reappearance_suppression.py tests/test_regex_safety.py \
		tests/test_ip_list_external_lookup_policy.py

# One instrumented pass, two separate floors: neither group can mask a
# regression in the other. Keep the original target for CI and local callers.
COVERAGE_SOURCES := http_api.relationship_handlers,http_api.relationship_scoring,http_api.relationship_topology,history_manager,monitor.ip_history,security.store,security.http
botnet-coverage:
	@set -eu; \
	COVERAGE_FILE=.coverage.botnet; \
	export COVERAGE_FILE; \
	trap '$(PYTHON) -c '"'"'import os; p = os.environ.get("COVERAGE_FILE"); p and os.path.exists(p) and os.unlink(p)'"'"'' EXIT; \
	$(PYTHON) -m coverage run --branch --source=$(COVERAGE_SOURCES) -m pytest -q tests; \
	$(PYTHON) -m coverage report --fail-under=80 http_api/relationship_handlers.py http_api/relationship_scoring.py http_api/relationship_topology.py; \
	$(PYTHON) -m coverage report --fail-under=80 history_manager.py monitor/ip_history.py security/store.py security/http.py

run:
	$(PYTHON) dns_monitor.py

e2e:
	npm ci
	npx playwright install chromium
	npm run test:e2e

lint:
	@if [ -x "$(RUFF)" ]; then \
		exec "$(RUFF)" check .; \
	else \
		echo "ruff not found; install with: pip3 install ruff" >&2; \
		exit 127; \
	fi
	$(PYTHON) scripts/check_maintainability.py

maintainability:
	$(PYTHON) scripts/check_maintainability.py
