# Code Review

## Current status — 2026-11-30

Revalidated all 47 claims against `master` at `40a1d434`, separating current source
and executed regressions from the historical notes below. Forty-two claims were
already addressed. Three further fixes are present in `master` at `dd958ab`:

- Custom decoder catalogs now have a new 256-definition limit per TXT/A type,
  checked before member compilation. This is not restoration of a historical cap.
- File-config integer fallback now handles `OverflowError`, including JSON
  `1e400`/`-1e400`, without rewriting the source configuration.
- New/changed ENS/SNS decoder options and TXT/A DSL step fields are validated
  before persistence/publication or precheck lookup. Unchanged saved definitions
  retain an explicit compatibility path; see `docs/API.md`. The new regressions
  are `tests/test_decoder_catalog_limits.py`, `tests/test_config_numeric_overflow.py`,
  `tests/test_decoder_schema_limits.py` and `tests/test_decoder_option_*.py`.

**ENSIP-15 name normalization is implemented in this follow-up.** Resolution uses
the Unicode-17 normalizer with a tested, normally resolved optional dependency
set. Helper, CLI, collector and HTTP precheck reject invalid labels without
repairing trailing dots or contacting RPC. Explicit raw node queries retain
their bypass. Configured names and history identities are not migrated.
Persistent regressions are `tests/test_ens_normalization.py` and
`tests/test_ens_precheck_normalization.py`; see `docs/API.md` for the input policy.

The compatibility parallel-query consumer now explicitly closes only its own
result generator on every loop exit, after publication locks unwind. Borrowed
iterators and existing exception/publication semantics are preserved. Regression
coverage is in `tests/test_engine_result_cleanup.py`; executor retirement no
longer relies on delayed generator finalization after a consumer failure.

## R44 — conditional raw JSON recovery

The working implementation stores eligible failed original writes in a bounded private file journal. Restart can restore the exact document without a new observation or notification. It does not overwrite a different predecessor or resurrect a retired target. See [the runtime contract and its limits](docs/DELIVERY_CONTRACT.md#recovering-a-failed-raw-history-save), `tests/test_raw_history_retry.py` and `tests/test_raw_history_guards.py`. The older SQLite launcher experiment was not adopted and its failures are not being reclassified as successes.

The restart regression forces a real filesystem replacement error, exits the writer without cleanup and compares the restored JSON with its original byte digest in another process. It checks acknowledged and pending notifications separately. At capacity, the runtime can reuse its own interrupted replay file; old or ambiguous evidence is not automatically evicted. An operator can [preview and move proven-obsolete records](docs/DELIVERY_CONTRACT.md#freeing-journal-space-without-deleting-evidence-linux) with the application stopped.

### Earlier requirement and design review (before implementation)

At the time of this review one requirement remained open:

**Durable raw-history retry after write failure and process exit.** Atomic JSON
replacement, later recollection and a surviving delivery ledger do not recover
an exact unwritten `meta/events/current` document. Bounded conditional retry has
been approved, but it is not implemented. The source-only reorganization in
`docs/HISTORY_RETRY_DESIGN.md` specifies the proposed same-key safety/source split,
keyless bootstrap, pre-unlink evidence custody and immutable source-proof handoff.
These are design contracts, not executed fixes. Configured-credential privacy,
privacy-generation fencing and exact durable predecessor proofs remain required.

The additional three SQLite scenarios verified local FULL-refusal preservation,
selected maintenance and a genuine 4,096-page rollback-image witness. The
pre-recovery policy gate remains **HOLD**: the tested `max_page_count` statement
enters recovery before installing its cap. No additional SQLite experiment or
R44 product implementation is included in this design revision. Refusing optional
store acquisition is not successful automatic recovery or closure of R44.
Until implementation and verification complete, `docs/DELIVERY_CONTRACT.md`'s
existing best-effort raw-history behavior remains authoritative.

The user authorized a local commit of the verified ENS/engine changes and these
design/status documents. No live provider/model calls, production restart,
deployment or push are included. Caller-owned untracked files remain excluded.

## Historical R44 checkpoint — 2026-12-03

**R44 remains open; product implementation has not started.** The completed
non-runtime closeout and its evidence limits are recorded in
[HISTORY_RETRY_PROGRESS.md](docs/archive/HISTORY_RETRY_PROGRESS.md). The first native
session failed before binding; the private v2 prototype has two unresolved
source blockers, SR-01/SR-02. Saved component passes and accepted evidence
accounting do not supply native recovery, physical-credit or product acceptance.
This checkpoint adds documentation only and does not change the runtime contract.

## Historical review and fixes

Original review against `master` at `793757c`. The findings and fix history below
are retained as historical evidence, not as current unresolved vulnerabilities.
No P0 issue was confirmed in that review.

## P1 — High

### 1. HTTP administration API listens on every interface by default

- Evidence: `dns_monitor.py:198` starts the HTTP server with `0.0.0.0`; the server exposes configuration and state-changing routes without authentication.
- Impact: a default deployment reachable from another host permits remote configuration changes and can expose configured integration data.
- Fix/test: default to `127.0.0.1`, provide an explicit `--http-host` override, and cover both parser behaviours.

### 2. History filenames accept path separators from domain-derived keys

- Evidence: `history_manager.py:34-37`, `history_manager.py:67-69`, and `history_manager.py:87-90` construct paths directly from `domain`; callers can use user-controlled configuration names.
- Impact: a crafted domain such as `../target` can read, write, or delete JSON outside `history_dir`.
- Fix/test: centralize a safe filename transformation that cannot escape the directory; test traversal and normal domain names.

### 3. Regex safety module fails to import on supported Python versions

- Evidence: `regex_safety.py:23-25` imports private `re._parser`, which is absent on the current Python 3.10 runtime; `make test` fails while importing `tests/test_regex_safety.py`.
- Impact: startup/import of decoder modules fails, and the complete test suite cannot run.
- Fix/test: use the public compatibility surface available across supported Python versions (with a guarded fallback) and retain the existing ReDoS regression suite.

### 4. Configuration persistence failures are hidden and runtime state is mutated first

- Evidence: `config_manager.py:77-83` catches write exceptions and returns no status; `http_api/config_post.py:57-104` mutates shared state before attempting persistence, so its `try/except` cannot detect the real writer failure or roll back. `http_api/settings_handlers.py:105-131` likewise returns success after logged save failure.
- Impact: clients receive success while changes disappear after restart; memory and disk can silently diverge.
- Fix/test: make writes atomic and exception-transparent, persist a candidate before publishing it to shared state, and return HTTP 500 without changing runtime state on failure.

### 5. Domain removal can race with an active monitor cycle

- Evidence: `monitor/engine.py:202-205` reads domain maps outside `_STATE_LOCK`; later `monitor/engine.py:248-255` writes `current_results[name][srv]` after an API removal can delete `name`.
- Impact: concurrent configuration updates can raise `KeyError`, abort a cycle, or recreate partial stale state.
- Fix/test: keep lookup/update under the state lock and tolerate removal; reproduce deletion between collection and commit.

### 6. MISP TLS verification is disabled

- Evidence: `alerts.py:109` initializes `PyMISP(..., False)` and `http_api_handlers.py:1861-1866` sends API credentials with `verify=False`.
- Impact: MISP API keys and responses are exposed to man-in-the-middle attacks.
- Fix/test: verify TLS by default, add an explicit opt-out setting only if required, and test constructor/request arguments.

## P2 — Medium

### 7. Teams webhook reports HTTP failures as success

- Evidence: `alerts.py:185-187` ignores the response status and returns `True` for 4xx/5xx responses.
- Impact: alert delivery failures are silent.
- Fix/test: call `raise_for_status()` (or inspect status) and return false on HTTP errors.

### 8. UI advertises DNS record types the backend queries as A records

- Evidence: `dns_frontend.js:2460-2461` offers `AAAA`, `CNAME`, `MX`, `NS`, `SRV`, and `CAA`; `dns_query.py:44-76` performs TXT only for `TXT` and A for every other type; `monitor/collect.py:127-137` labels all non-TXT DNS snapshots as A.
- Impact: displayed type and queried data disagree, producing incorrect monitoring results.
- Fix/test: either implement generic record querying/typing or restrict the UI; add contract tests for each supported type.

### 9. Extracted settings POST bypasses the shared request-size limit

- Evidence: `http_api/settings_handlers.py:52-54` reads attacker-controlled `Content-Length` directly instead of `http_api.request_limits.get_request_body`.
- Impact: this route can still allocate/read an oversized request even though other extracted routes are bounded.
- Fix/test: use the shared limiter and verify an oversized settings request returns 413 without reading the payload.

### 10. JSON string `"false"` enables VirusTotal enrichment

- Evidence: `http_api/relationship_handlers.py:787-798` defines a strict boolean parser but line 804 uses `bool(data.get(...))` for `include_vt`.
- Impact: clients intending to disable paid/remote enrichment can unexpectedly trigger up to thousands of external lookups.
- Fix/test: parse `include_vt` with the existing helper and cover boolean and string forms.

### 11. Thread-per-request server has no concurrency bound

- Evidence: `http_server.py:71` subclasses `ThreadingHTTPServer` without limiting active handlers.
- Impact: many slow connections can exhaust threads/file descriptors even with bounded bodies.
- Fix/test: add a bounded request semaphore or worker pool and test that excess concurrent requests are rejected or queued safely.

## P3 — Low / test quality

### 12. ENS corpus regression test silently skips when its fixture is absent

- Evidence: `tests/test_ens_decoder.py:54-59` skips if `docs/ens/betavpn-network-full-decoder.json` is missing; the fixture is absent from current HEAD.
- Impact: a high-value decoder compatibility test does not run in normal CI.
- Fix/test: restore a licensed compact fixture or make the corpus an explicit CI artifact; avoid a silent permanent skip.

## Additional findings received from the asynchronous clean-tree audit

The following findings were reproduced against `793757c` by the delayed
read-only audit and remain reachable after the fixes above. They are ordered
by impact and will be remediated in this order.

### P1 — Asynchronous relationship jobs have no admission bound

- `http_api/relationship_handlers.py` accepts every submission into a global
  job map and `ProcessPoolExecutor` queue. Pending payloads and metadata can
  therefore grow without limit.
- Add a fixed running-plus-pending limit, reject excess submissions, and test
  with a non-completing executor.

### P1 — ENS and SNS targets with the same name/key collide

- `config_manager.domain_identity()` and `domain_storage_name()` label both
  target types as ENS. Normalization drops one target and runtime state can
  overwrite the other.
- Include the actual target type in both identities and storage keys.

### P1 — SNS collection ignores the configured record key

- `monitor/collect.py` always calls a TXT-only SNS helper and `sns_query.py`
  always builds a `/TXT` endpoint although configuration preserves
  `ens_text_key` for SNS targets.
- Pass a validated/URL-encoded configured record key through collection.

### P2 — Implemented settings and decoder update/delete routes are unwired

- `POST /settings` returns 404, while `PUT` and `DELETE /decoders/custom`
  fall through to the base handler's 501 response.
- Wire the delegated handlers with the common request limit and verify the
  real handler method contract.

### P2 — No-op ENS/SNS config saves purge live state

- `http_api/config_post.py` compares raw configured names with decorated
  runtime storage keys, classifying retained ENS/SNS state as orphaned.
- Compare canonical `domain_storage_name()` values and test no-op saves.

### P2 — Force-resolve requests overwrite one shared slot

- Each `/resolve` request replaces `_force_resolve`; multiple accepted
  requests before the next monitor cycle silently lose all but the last.
- Use a bounded FIFO and return an explicit overload response when full.

### P2 — Transient VirusTotal failures are cached as authoritative negatives

- `vt_lookup.get_ip_report()` stores `None` after timeouts and HTTP failures,
  suppressing retries for the full normal cache TTL.
- Do not cache transient failures; test first-failure/second-success behavior.

### P2 — Domain settings payload fields are ignored

- `/config` ignores `ens_rpc_url` and `DEFAULT_SNS_PROXY_HOSTS` sent by the
  frontend while still returning success.
- Persist validated values and cover the frontend payload round trip.

### P3 — Canonical unittest discovery skips function-style decoder tests

- `tests/test_a_decoder.py` contains pytest-style top-level tests that
  `unittest discover` does not collect.
- Convert them to `unittest.TestCase` so `make test` executes them.

## 2026-08-19 follow-up hardening pass

The following findings were reproduced against the then-current `master` and
closed with regression tests. They were handled as small, independent changes
to keep rollback and review straightforward.

1. **P1 — Unbounded/ill-typed runtime worker settings:** `/config` accepted
   malformed `interval`, `max_workers`, and DNS server collections, allowing
   monitor crashes or excessive resource allocation. Fixed in `27ad90a`.
2. **P2 — Decoder collection type confusion:** dictionary/string decoder
   payloads were silently converted into lists of keys/characters. Fixed in
   `27ad90a` by requiring list payloads and bounding collection sizes.
3. **P2 — SNS metadata dropped by snapshot cloning:** `sns_decode` and
   `sns_options` disappeared at state boundaries. Fixed in `c4c857a`.
4. **P2 — SNS metadata absent from `/results`:** raw and aggregate API results
   did not expose the configured SNS key/decoder/options. Fixed in `c4c857a`.
5. **P2 — SNS metadata lost after restart:** history restoration rebuilt only
   DNS/ENS fields. Fixed in `c4c857a` by using the common snapshot clone path.
6. **P2 — Unbounded history retention:** every change event remained in memory
   and on disk forever. Fixed in `16a8f99` with newest-first bounded retention.
7. **P1 — Invalid `Content-Length` accepted as empty:** malformed and negative
   framing could reach mutation handlers as an empty body. Fixed in `6a5d35b`.
8. **P1 — Unsupported transfer framing ignored:** chunked request bodies were
   not decoded or rejected, leaving bytes on persistent connections. Fixed in
   `6a5d35b` by explicit 400 responses and connection close.
9. **P1 — Malformed file settings crash startup/cycles:** direct config edits
   could bypass API validation and raise during integer conversion. Fixed in
   `0c62a5a` with safe defaults and hard upper bounds.
10. **P2 — Worker exception aborts a full domain cycle:** an unexpected query
    worker exception escaped `Future.result()` and stopped remaining result
    processing. Fixed in `a38af68` with per-future isolation and accounting.

## 2026-08-19 delayed parallel-audit follow-up

The delayed audit reports were produced against older commits, so every item
was checked again against current `master`. Findings already covered by the
hardening pass above were discarded. The following independently reproduced
issues were fixed:

1. **P1 — Active relationship jobs expired from capacity accounting:** TTL
   cleanup removed queued/running jobs and allowed the pending-job bound to be
   bypassed. Fixed in `df87540`; only terminal jobs age out now.
2. **P1 — Forced resolution persisted arbitrary domains:** `/resolve` could
   create unbounded in-memory and per-domain history state outside the active
   configuration. Fixed in `49935c3` by requiring configured identities and
   limiting each request to 64 domains.
3. **P2 — Forced resolution ignored requested resolvers:** the handler dropped
   `servers` before the engine consumed the queue entry. Fixed in `49935c3`;
   configured resolver subsets are validated and preserved.
4. **P2 — SNS proxy path ambiguity:** mixed-case `.SOL` names were suffixed a
   second time and path separators were inserted unescaped. Fixed in `21f1a95`
   with lowercase canonicalization, length checks, and segment encoding.
5. **P1 — Slow HTTP clients held workers indefinitely:** accepted sockets had
   no read timeout. Fixed in `93a1590` with a bounded socket timeout.
6. **P1 — Full HTTP worker capacity blocked the accept loop:** semaphore
   acquisition waited indefinitely and could also block shutdown. Fixed in
   `93a1590` with non-blocking admission and an explicit 503 response.
7. **P2 — Concurrent VirusTotal misses duplicated outbound requests:** cache
   misses for one IP were not coalesced. Fixed in `fc03571` with per-IP
   single-flight coordination.
8. **P2 — VirusTotal cache writes were non-atomic and failures were forgotten:**
   direct truncating writes could corrupt the cache, while failed flushes still
   cleared the dirty flag. Fixed in `fc03571` using fsync plus atomic replace
   and retry-preserving dirty state.
9. **P2 — BTEA decoder discarded a valid plaintext IPv4:** only the transformed
   word-order variant was returned. Fixed in `74d7d8d` by preserving the
   decoded address while retaining the compatibility variant.
10. **P2 — `/verify` returned fabricated negative results:** the endpoint did
    no lookup but responded 200 with `verified: false`. Fixed in `55dc73c` by
    returning an explicit 501 until real verification is implemented.

The historical design-candidate list is superseded by the current status above.
Production cycle-wide scheduling, owned lifecycle metadata persistence and
SIGTERM/relationship-executor shutdown are now implemented and covered by
retained regressions. Strict fresh decoder-option admission is included in this
follow-up. See the R44 section above for the current raw-history behavior.
