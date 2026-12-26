# Testing TraceDNS

Use a clean checkout without service state and a new Linux Python 3.11 or 3.12
virtual environment. Do not install into a running service's `.venv`. The
loopback wrapper isolates networking, **not** the checkout or its data.

## Record evidence regressions

Use the isolated ENS profile and loopback wrapper below. Run `python -m pytest -q tests/test_ens_record_*.py tests/test_ens_distribution_watch.py tests/test_domain_vt_prepare.py` and `npm run test:e2e -- tests/e2e/ens-record-state.spec.js` inside that wrapper. A parked record must remain distinguishable from a failed lookup, including after restart. The fixtures do not establish live provider availability.

For transformed DNS A responses, run `python -m pytest -q tests/test_a_record_provenance.py tests/test_ip_projection.py tests/test_domain_vt_prepare.py` and `npm run test:e2e -- tests/e2e/view-domain-analysis.spec.js` under the same guard. Check the 256/257 boundary, legacy absence, empty answers, raw-only changes, restart and VT exclusion separately.

For [offline research comparisons](RESEARCH_EVIDENCE.md), run `python -m pytest -q tests/test_research_iocs.py tests/test_research_evidence.py tests/test_access_policy.py tests/test_maintainability_contract.py` and `npm run test:e2e -- tests/e2e/research-evidence.spec.js tests/e2e/view-relationships.spec.js`. These use synthetic CSVs and the full status download, not a network feed. The optional fixed-edition check is separate from CI.

For DNS views, run `python -m pytest -q tests/test_dns_view*.py tests/test_config_manager.py tests/test_monitor_deletion_race.py tests/test_passive_dns.py` and `npm run test:e2e -- tests/e2e/settings.spec.js`. Check legacy names, explicit resolver approval, force selection, membership changes across restart, deletion and independent sibling histories. Passive comparison uses only the supplied CSV.

## Python-only feedback loop

Run from the repository root. Set `PYTHON` explicitly so Make and the wrapper
select the same interpreter. Installation needs network access; the tests do not.

```bash
work=$(mktemp -d)
python3.12 -m venv "$work/candidate"
export PYTHON="$work/candidate/bin/python"
"$PYTHON" -m pip install -r requirements-bootstrap.txt
make install-dev
"$PYTHON" -m pip check
bash scripts/ci/loopback_only.sh make test-fast
```

`make install` installs only the base runtime (`requirements.txt`).
`make install-dev` adds the `requirements-dev.txt` overlay: pytest, pytest-cov,
coverage, PyYAML and python-dotenv. For an ENS candidate **replace**
`make install-dev` above with:

```bash
"$PYTHON" -m pip install -r requirements-ens.txt -r requirements-dev.txt
```

Both profiles use `constraints.txt`; the overlay does not enable ENS. The
browser fixtures also need the overlay: the DHT server imports a pytest module.
Ruff and pip-audit belong in a separate tools environment, not in the candidate.

## Choosing a test command

| Target | Scope |
| --- | --- |
| `make test-fast` | Explicit Python-only unit files covering decoders, access policy, history retention, request limits and other contracts. No Node or Chromium setup. |
| `make test-integration` | All other pytest files, including server, persistence, instrumentation, Node and Chromium cases. New files land here by default. |
| `make test` | Exhaustive plain pytest in one process, preserving collection and test order. Use this for acceptance, not two separate runs. |
| `make test-concurrency` | Selected scheduling, rejection, wakeup and lifecycle controls, including real-clock settings checks. |
| `make test-ci-integration` | PR remainder: all pytest cases outside fast, concurrency and browser selections. Includes Node-based contracts. |
| `make test-browser` | Real Chromium cases driven by pytest, including individual cases in mixed modules. Requires installed browser fixtures. |
| `make test-reliability` | Two fresh pytest processes with real-clock controls and a native Chromium scenario; one sustained CPU-contention probe. Requires installed browser fixtures. |
| `make security-regression` | Isolated verbose replay of the fixed security corpus, with skip reasons. |
| `make botnet-coverage` | One exhaustive branch-instrumented pytest pass feeding both coverage floors below. |
| `make botnet-coverage-pr` | Same coverage gates except that pytest Chromium cases run separately, without tracing. |
| `npm run test:e2e` | Separate Playwright suite in `tests/e2e`; not included in pytest. |

The fast list in `Makefile` is deliberately opt-in. Add only self-contained
Python test modules there; `test-integration` ignores exactly those files.
To inspect either selection without executing tests, prefix the wrapper with
`PYTEST_ADDOPTS=--collect-only`.

For delivery regressions, run `tests/test_delivery_observation_admission.py`
for publication order and source failures, and `tests/test_delivery_teams_batches.py`
for wire limits and timestamps. The original `test_stage3_core_runtime` and
`test_delivery_review_components` imports remain shared fixtures, not test selections.

## Full checks

Use Node 24 and the locked npm dependencies. Install Chromium **before** entering
the network namespace. `make e2e` combines installation and execution, so use
the split steps below to enforce offline test bodies.

```bash
python3.12 -m venv "$work/tools"
"$work/tools/bin/python" -m pip install -r requirements-bootstrap.txt
"$work/tools/bin/python" -m pip install -r requirements-ci.txt
npm ci
npx playwright install --with-deps chromium
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt  # Debian/Ubuntu
bash scripts/ci/loopback_only.sh make lint RUFF="$work/tools/bin/ruff"
bash scripts/ci/loopback_only.sh make test
bash scripts/ci/loopback_only.sh make security-regression
bash scripts/ci/loopback_only.sh make botnet-coverage
bash scripts/ci/loopback_only.sh npm run test:e2e
```

## CI selection and failure evidence

On pull requests all four Python/profile combinations run `test-fast`.
Python 3.11 base and 3.12 ENS also run `test-concurrency` and
`test-ci-integration`. The required 3.12 ENS coverage job runs `test-browser`
once without tracing, then `botnet-coverage-pr`. This avoids running the same
browser fixtures three times. `tests/test_ci_test_targets.py` compares actual
collected pytest IDs: fast + concurrency + integration remainder + browser
must partition the full suite exactly once. Security and coverage deliberately
repeat cases and are not part of that partition.

Pushes to master, schedules and manual runs keep all four plain full suites
and full 3.12 ENS coverage. The 3.12 ENS plain job also runs `test-reliability`
against fresh fixtures, stopping at the first failing round. Both samples
run the authenticated `auth-error` browser scenario with native scheduling.
Round two also reads settings 13 times over a minute on the same server while
a CPU worker runs. It checks every response and stops the worker on failure;
it does not guarantee scheduler preemption or simulate a production load.
Reports are `reliability.xml` and `reliability-2.xml` with separate diagnostic
roots. A second round never replaces a failed result. All events retain four dependency audits and
the isolated security corpus on each combination. The instrumented run on
either path enforces two independent **80%** branch-enabled aggregate gates:

- `http_api/relationship_handlers.py`, `http_api/relationship_scoring.py`, `http_api/relationship_topology.py` and `tracedns/relationship_presentation.py`;
- `history_manager.py`, `monitor/ip_history.py`, `security/store.py` and `security/http.py`.

Neither group's score can compensate for the other. The reports appear in the
coverage log; the temporary coverage database is removed on exit. Plain and
instrumented runs retain separate JUnit and browser diagnostics. The standalone
Chromium, lint and dependency-audit jobs also remain required.

On pytest job failure, `scripts/ci/failure_summary.py artifacts` summarizes
JUnit outcomes and bounded server metadata in the step summary. A diagnostic
event or intentional HTTP 503 is not in itself a failed test. Use the failed
JUnit ID and the matching invocation's `server.json` to check the encode phase,
commit flag and remaining absolute and slice times. Failed job polls with a
200 response and `privacy_unavailable` are counted separately from settings
503s, not as distinct jobs or JUnit failures. Missing or partial evidence
is not a successful check. Never replay a settings save to diagnose a missing
response: a write can already have committed.

The audit needs network access and a fresh output path. Like CI, audit the
whole tested candidate including the development overlay and installer:

```bash
bash scripts/ci/audit_environment.sh "$PYTHON" "$work/tools/bin/pip-audit" "$work/audit"
```

See [namespace and TLS troubleshooting](VALIDATION.md#local-test-failures-tls-and-archive-permissions)
for rootless Linux/WSL. Keep the wrapper in place; do not fall back to host networking.

## Verify the Docker build

Build outside the network wrapper. Use a fresh output directory and inspect the
exact image, not a mutable tag. Docker can omit the final newline in `--iidfile`;
plain `read` then exits nonzero under `set -e` even for a complete digest.

```bash
set -eu
out=$(mktemp -d)
docker build --iidfile "$out/image.id" .
iid=$(python3 scripts/ci/docker_image_id.py "$out/image.id")
docker image inspect --format '{{.Id}} {{.Config.User}} {{json .Config.Healthcheck.Test}}' "$iid"
docker run --rm --network=none --read-only --cap-drop=ALL "$iid" python dns_monitor.py --help >/dev/null
```
