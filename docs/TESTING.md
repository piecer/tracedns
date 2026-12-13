# Testing TraceDNS

Use a clean checkout without service state and a new Linux Python 3.11 or 3.12
virtual environment. Do not install into a running service's `.venv`. The
loopback wrapper isolates networking, **not** the checkout or its data.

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
| `make security-regression` | Isolated verbose replay of the fixed security corpus, with skip reasons. |
| `make botnet-coverage` | One exhaustive branch-instrumented pytest pass feeding both coverage floors below. |
| `npm run test:e2e` | Separate Playwright suite in `tests/e2e`; not included in pytest. |

The fast list in `Makefile` is deliberately opt-in. Add only self-contained
Python test modules there; `test-integration` ignores exactly those files.
To inspect either selection without executing tests, prefix the wrapper with
`PYTEST_ADDOPTS=--collect-only`.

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

Pull requests run the plain full suite on Python 3.11 base and 3.12 ENS. The
other two combinations run `make test-fast` without installing browser fixtures.
All four still resolve dependencies, run the isolated security corpus and have
separate dependency audits. Pushes to master, schedules and manual runs keep
all four plain full suites. The extra Python 3.12 ENS coverage job is
intentional: tracing can affect the instrumentation and lifecycle tests. Its
single run produces two independent **80%** branch-enabled aggregate gates:

- `http_api/relationship_handlers.py`, `http_api/relationship_scoring.py` and `http_api/relationship_topology.py`;
- `history_manager.py`, `monitor/ip_history.py`, `security/store.py` and `security/http.py`.

Neither group's score can compensate for the other. The reports appear in the
coverage log; the temporary coverage database is removed on exit. Plain and
instrumented runs retain separate JUnit and browser diagnostics. The standalone
Chromium, lint and dependency-audit jobs also remain required.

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
