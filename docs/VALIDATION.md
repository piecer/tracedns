# Candidate validation and promotion

The dependency and CI changes and the four UI extractions (target identity,
Query results, relationship map and graph) are in `master` as of `ec17c9d`.
Code integration is not deployment approval. Identify the actual service and
its interpreter before migration; a local virtual environment is not evidence
of the production Python version.

## Environments

Use a new Python 3.11 or 3.12 virtual environment. `requirements.txt` includes
`constraints.txt`; `requirements-ens.txt` includes the base requirements and
Web3. Both profiles use normal pip dependency resolution. The shared constraint
set pins the resolved base and optional ENS packages; constraints alone do not
install optional packages. Linux 3.11/3.12 are the verification matrix; later
Python/platform combinations require their own installation and test results.

PyMISP stays on the 2.4 series at 2.4.198. This removes the old jsonschema<4
constraint without requiring a PyMISP 2.5 migration. Web3 7.16.0 is tested through
real loopback JSON-RPC, including the installed provider's deadline/retry path.
Web3 6.20.4 was not selected: its lru-dict build needed Python development
headers missing from the clean local Python 3.12 installation. The new direct
jsonschema requirement preserves existing API schema tests after PyMISP stopped
pulling it transitively.

## Local commands

Install dependencies and Chromium with network available, then run test bodies
inside a loopback-only namespace. Use an explicitly selected candidate Python;
do not implicitly reuse a running service's `.venv`.

```bash
python3.12 -m venv /path/to/new-candidate
/path/to/new-candidate/bin/python -m pip install -r requirements-bootstrap.txt
/path/to/new-candidate/bin/python -m pip install -r requirements-ens.txt -r requirements-dev.txt
python3.12 -m venv /path/to/new-tools
/path/to/new-tools/bin/python -m pip install -r requirements-bootstrap.txt
/path/to/new-tools/bin/python -m pip install -r requirements-ci.txt
npm ci
npx playwright install --with-deps chromium
export PYTHON=/path/to/new-candidate/bin/python
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
bash scripts/ci/loopback_only.sh make test
bash scripts/ci/loopback_only.sh make security-regression
bash scripts/ci/loopback_only.sh make botnet-coverage
bash scripts/ci/loopback_only.sh make lint RUFF=/path/to/new-tools/bin/ruff
bash scripts/ci/loopback_only.sh npm run test:e2e
bash scripts/ci/audit_environment.sh "$PYTHON" /path/to/new-tools/bin/pip-audit /path/to/new-audit-output
```

The network wrapper refuses host-network fallback. It needs Linux network
namespaces, `ip`, and `setpriv`; on hosts disallowing user namespaces it tries
passwordless `sudo unshare` and drops all capabilities before running tests.

### Local test failures: TLS and archive permissions

If the TLS adapter tests fail at `get_ca_certs(binary_form=True)[0]`, the
candidate Python hasn't loaded any CA certificates into that context. Set
`SSL_CERT_FILE` to your system's trusted CA bundle before invoking the wrapper
(the Debian/Ubuntu path is shown above). Do not disable TLS verification.

If archive tests report `refused` with zero records on a rootless Linux or WSL
run, check ownership **inside** the wrapper: `bash scripts/ci/loopback_only.sh stat -c '%u %a %n' /home`.
A host-root-owned `/home` can appear as UID `65534` in the single-user namespace.
The archiver correctly rejects that ancestor even when the test's own directory
is mode `0700`. Changing the leaf's permissions won't fix its ancestry.

For this case, use a fresh, private scratch directory as `/tmp` **only inside a
private mount namespace**. Run from the project root with the checkout, candidate
Python and tools outside `/tmp`; keep `PYTHON` and `SSL_CERT_FILE` set as above.
The normal wrapper still enforces loopback-only networking and drops capabilities
before running the tests. Neither the host's `/tmp` nor archive policy is changed.

```bash
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tracedns-tests.XXXXXXXX") &&
unshare --user --map-current-user --keep-caps --mount --propagation private \
  bash -euc 'mount --bind "$1" /tmp; export TMPDIR=/tmp; exec bash scripts/ci/loopback_only.sh make test' \
  tracedns-tests "$scratch"
```

Test artifacts remain in `$scratch` after the command exits. If private mounts
are unavailable, use a supported Linux runner rather than bypassing isolation.

### Dependency audit

The audit runs separately with network access. Its output directory must not
already exist. Scanner errors, skipped packages, incomplete/empty JSON, and
known vulnerabilities fail the gate. No advisory suppressions are configured.
Inventories use `pip freeze --all`, including setuptools (required by GeoIP)
and pip, even on Python 3.11 where default freeze hides them. The bootstrap
requirements pin the installer in new candidate/tool environments; original
service environments remain unchanged. Installer vulnerabilities block the
same audit rather than being omitted as tooling debt.

The fixed security corpus is an offline regression set, not an estimate of
coverage on unseen threats. Original observations in `docs/ens/` and the tests
remain unchanged; the deployment example deliberately contains no targets.
CLI tests verify no RPC occurs when neither an ENS name nor an explicit node
is provided, and verify name, node, combined target and direct resolver calls.

## Test instrumentation

Fault-injection helpers preserve the caller's tracing/profiling hooks. Python
3.11 uses guarded legacy opcode tracing. On Python 3.12, actual instruction
faults use code-local `sys.monitoring` events with a thread-owner filter: legacy
opcode flags otherwise leave interpreter-wide instrumentation overhead after
restoration. Tool IDs and callbacks are released on normal and exceptional
exits; exhausted IDs or an existing instruction owner cause explicit refusal,
not replacement of another observer. Independent line observers remain active.
The deliberately intrusive legacy-hook and frame-flag controls run in fresh
subprocesses; actual lifecycle faults remain in the native collector's process.
Fresh-process and native-coverage tests retain exact allocation boundaries,
once-only faults, alias retirement, budget restoration and subsequent work.
Ordered regressions execute real faults, the unchanged 1,101-entry workload
and a measured sentinel. No time budget, coverage core or floor is relaxed.

The [PR and full CI selections](TESTING.md#ci-selection-and-failure-evidence)
separate Chromium scheduling from coverage on PRs. Each settings receipt and
each prepared prompt/result check may resume once after an inner wall-clock
interruption, sharing the existing post-capture fence allowance. Initial job
admission and source-lease checks remain strict. All checks retain the absolute deadline,
2 ms slices and cumulative work limits. The controls exercise successful
recovery, exhausted credit, changed authority and single-commit behavior.
They demonstrate a possible schedule, not the cause of a particular runner
preemption. Catalog readiness tests stop at draft editing; the dedicated
decoder E2E still verifies settings, provider work and registration.

## Hosted checks and branch protection

For each candidate, compare the exact merged tree with the reviewed tree and
verify the [PR](https://github.com/piecer/tracedns/actions/runs/52963461930)
and [master push](https://github.com/piecer/tracedns/actions/runs/52987407396)
results separately. These links are for #61, not for later revisions.
`master` requires the GitHub Actions check `required CI checks`, which aggregates
unit, relationship coverage, lint, browser and dependency audit. Verify the
live policy, including strict and administrator enforcement, before promotion.
See [test selection](TESTING.md#ci-selection-and-failure-evidence) for the
different PR and full-run jobs.

A local assertion failure and a failed historical PR are separate evidence.
For a hosted negative control, use an approved disposable test-only branch
with one intentional assertion failure and unchanged workflow. Record its
base/head, exact failed test, failed required check and blocked merge state.
Close without merging, then check that `master` and protection are unchanged.
Do not attempt a merge or weaken the policy to test enforcement.

## Production cutover record

Complete this checklist in the private change record, not in a public PR. Use
references to protected evidence, not configuration, raw records or credentials.
Leave an unobserved check open. A fixture replay cannot close a live check.

- [ ] **Identify and authorize.** Record the host, service manager and unit or
  container, service owner, deployed and candidate revisions, actual interpreter
  and base/ENS profile, MISP use, maintenance window and rollback owner. If
  Python 3.10 is in use, approve migration to a separately tested environment.
  For Compose, compare [launch options and retention](security/deployment.md#compose-migration)
  before starting even a restored copy. Keep the existing launcher if the policies differ or cannot be confirmed.
- [ ] **Verify the actual profile.** In an isolated candidate matching the
  deployment interpreter and dependencies, require `pip check` and a clean
  inventory audit. When ENS and MISP run together, install the ENS profile and
  test overlay as above. Run the following with the selected candidate Python:
  `bash scripts/ci/loopback_only.sh "$PYTHON" -m pytest -v -ra tests/test_ens_cli_explicit_target.py::test_same_process_ens_then_misp_attribute_and_sighting`.
  Require one pass for the same-process fixture RPC read and mock MISP attribute
  and sighting. A skip, missing result or failure blocks that deployment.
- [ ] **Establish a baseline.** Retain the old executable, environment, pinned
  inventory and a comparable observation interval. Record query counts, DNS
  errors/timeouts, notification outcomes, duplicate deliveries, reappearances,
  removal timing and DHT high-water marks. Identify gaps and counter resets.
- [ ] **Back up and restore.** After explicit approval, stop the service and
  verify that all writers and senders have stopped. A live backup of one SQLite
  database is not a consistent backup of the service. Follow the
  [backup and recovery instructions](security/deployment.md#백업과-복구) for the
  configuration, complete history and security directories, pending databases,
  journals and all separately configured state. Verify permissions, digests and
  database integrity on isolated restores; never test against the only backup.
- [ ] **Compare.** Replay identical inputs on separate old and new restores
  with outbound traffic blocked and mock destinations. Reconcile managed IPs,
  endpoints, sequence numbers, grace windows and delivery receipts. Investigate
  any unexplained difference before allowing writes.
- [ ] **Switch once.** Verify the old writer is stopped. Deploy the server,
  HTML and scripts as one version; restart only the approved instance. Confirm
  one writer and sender, the expected revision, authenticated reads and UI
  assets. `/healthz` proves liveness only. Record the actual switch time in UTC.
- [ ] **Observe for 24 real hours.** Compare with the baseline and retain
  timestamped observations covering the entire window, including at switch and
  at or after +24 h. Check [delivery progress](DELIVERY_PROGRESS.md) as well as
  provider acknowledgements. An incomplete accounting flag or missing interval
  is not zero loss. Record any gaps and extend observation as needed.
- [ ] **Decide and sign off.** Stop the cutover immediately on any promotion of
  unauthenticated data, sequence regression, duplicate delivery or removal alert
  before the 24-hour grace period. Stop the candidate writer and sender before
  rollback. Prefer compatible current state; reconcile observations and MISP/Teams
  acknowledgements since the backup before restoring older state. Never replay
  an uncertain delivery blindly. Record the decision and a remediation deadline
  if temporary rollback restores a vulnerable version.
