# Maintaining TraceDNS

This guide describes the ownership boundaries used by the maintainability refactor.
It is not a claim that all architectural debt has been removed. The execution plan,
per-stage status and verification receipts are recorded separately.

## Where to make a change

| Change | Primary owner | Keep out of this owner |
|---|---|---|
| HTTP method/path wiring and legacy handler methods | `http_api_handlers.py` | New feature-sized calculations or provider workflows |
| Validate a target before monitoring | `http_api/domain_precheck.py` | HTTP server creation, Local AI service creation, persistent configuration writes |
| Domain analysis snapshots, IP roles and AS summaries | `http_api/domain_analysis.py` | Direct provider imports, cache ownership and server creation |
| Current/history observations to IP rows | `http_api/ip_projection.py` | Locks, snapshot acquisition, caches, providers and wall-clock reads |
| Relationship similarity/gating/evidence assessment | `http_api/relationship_scoring.py` | HTTP, jobs, VirusTotal, persistence and AI services |
| IP-list parsing, enrichment and hints | `tracedns/ip_list.py` | HTTP body reads, global provider selection or cache ownership |
| Candidate buckets, work limits, connectivity and ranked pair display | `http_api/relationship_topology.py` | HTTP, external lookups and score policy |
| Cluster hints and graph nodes/edges for display | `tracedns/relationship_presentation.py` | Scoring, HTTP, jobs and external lookups |
| Relationship feature extraction, enrichment, jobs and response orchestration | `http_api/relationship_handlers.py` | A second implementation of the scoring rules |
| TXT custom decoder creation and registration | `txt_decoder.py` | Independent copies of the DSL interpreter for preview and registration |
| Target identities, saved rows and storage names | `ui_target_identity.js` | Settings writes, deletion decisions and requests |
| Query current/history/MISP result pages and lazy details | `ui_query_results.js` | Requests, authentication, cancellation and query lifetimes |
| Relationship country map, SVG, country summaries and local geometry cache | `static/relationship_map.js` | Analysis jobs, input changes, authentication, tab switching and focus |
| Relationship graph selection, Cytoscape instance, layout and tap details | `static/relationship_graph.js` | Scoring, requests, accepted result, tabs, table and map |
| History selection, requests, pages and lazy raw details | `static/history_view.js` | Authentication policy and global navigation |
| Domain Verify summary and paged evidence panels | `static/domain_verify_view.js` | Request ownership, authentication and result storage |
| Offline research CSV and full-export input | `tracedns/research_iocs.py` | Network, subprocesses, web routes and service state |
| Source normalization, revision and snapshot evidence | `tracedns/research_evidence.py` | I/O, monitoring, IP-list parsing and scoring |
| Local research report validation and review | `static/research_evidence.js` | Upload, persistence, enrichment and relationship actions |
| Delivery health UI | `delivery_health.js` | Delivery resend/diagnostics mutations, global auth policy |
| AI provider settings panel | `ai_settings.js` | Main settings/configuration draft, automatic credential retry/rebase |
| Navigation, shared screen state and composition | `dns_frontend.js` | New self-contained feature lifecycles |
| Request authentication, CSRF and permission retirement | `auth_frontend.js`, `security/http.py`, `security/policy.py` | Feature-local substitutes for the shared authorization boundary |
| Source/file/function and import-direction ratchets | `scripts/check_maintainability.py` | Runtime feature behavior or repository-wide formatting policy |

## Preserve the existing owners

The production bootstrap in `dns_monitor.py` composes the configuration service,
state repository, delivery runtime and lookup runtime, and passes the same owners
to the HTTP server. The production lookup path uses `OwnedScan`; the legacy helper
path is not interchangeable with it.

Do not move transaction boundaries, leases, cleanup, last-good retention, cache
publication or lock acquisition merely to make a file shorter. In particular:

- The HTTP IP-row adapter owns snapshot acquisition and versioned cache publication;
  the projection function only transforms snapshots already captured by its caller.
- `ConfigService` still owns serialized configuration commits and post-commit
  runtime application. Its remaining HTTP-related dependencies are known debt,
  not permission to reorder credential receipts or delivery reconfiguration.
- The relationship job service belongs to the server that created it. Tests of
  ownership should inject their own service and executor rather than clear or
  replace module-global job state.
- HTTP security wrapping and background-service startup/shutdown order remain in
  the existing composition path.

## Pure computation and compatibility adapters

The relationship scoring, topology, presentation and IP projection modules are leaf computations. They
must not import server, provider, worker, clock or persistence modules. Local AI
facts/evidence consumers import scoring directly; they must not obtain a pure
calculation by importing the HTTP/job orchestration module.

The old relationship helper names remain available through the handler module for
compatibility. New consumers should use the leaf module. Keep scoring weights,
family caps, evidence ordering and missing-value semantics in that one place.

The domain precheck and analysis adapters retain the established provider patch points in
`http_api_handlers`. Resolve replaceable dependencies at use time, not when
a handler is created. Otherwise an existing injection or test can change a
provider without affecting the function actually called. New focused tests may
call the feature module with explicit dependencies and a minimal context; they
should not instantiate a complete HTTP/AI service just to exercise parsing.

## Decoder changes

TXT preview/create and registration share a single builder. Registration adds
name/duplicate checks and publication; creation must not mutate the registry.
Preserve regex validation context and error types, and preserve the existing
relationship between a compiled callable and its supplied steps.

Do not infer that TXT, A and ENS use identical semantics because their operations
have similar names. Existing differences include leading-zero IP handling,
string/bytes conversion, XOR key interpretation and authenticated endpoint
policy. A generic cross-decoder framework is deliberately not part of this refactor.

## Frontend composition

The UI continues to use classic scripts without a bundler. `delivery_health.js`,
`static/history_view.js`, `static/domain_verify_view.js`, `static/research_evidence.js`,
`static/relationship_map.js`, `static/relationship_graph.js` and `ai_settings.js`
define factories; loading a file must not start timers,
requests or mutations. `dns_frontend.js` explicitly creates each component at its
existing initialization point. The HTML loads these definitions once, synchronously,
before the main script. `ui_target_identity.js` exports pure functions for Settings,
Verify, analysis and resend. Keep first-identity-wins and storage spelling distinct;
only bare config strings expand into lists. `ui_query_results.js` creates a renderer
using the main script's result map. Replacing or clearing a projection retires its
page and disclosure callbacks; rendering never triggers a provider read.

Keep each component's state, request ownership and lifecycle together:

- Health owns schema/size validation, last-good presentation, polling completion
  pacing and auth/visibility retirement. It must not add requests for viewers or
  silently reset an accounting-incomplete warning.
- AI settings owns revision/draft/key generations and its read/write lifetimes.
  A late response cannot overwrite a newer draft; auth recovery makes explicit
  Load possible instead of automatically fetching or saving credentials.
- Domain Verify renders one evidence page at a time from the caller's result.
  Opening a panel or turning a page does not run a lookup. Applying a decoder
  calls the existing validation action. The main script retains cancellation.
- The relationship map shares pending and successful geometry reads within the
  factory instance. Clearing the view retires pending renders and country controls,
  not the static geometry. Only an active marker may pass the selected addresses
  back to the main script for analysis. Keep the map script, HTML, server allowlists
  and main script together on deploy or rollback; restart the serving process.
- The graph uses server-provided order and strengths when available; only legacy
  pairs are sorted locally. Both paths render at most 400 nodes and 600 edges.
  A minimum score of zero is valid for both the summary and edge styles.
  COSE is used up to 180 nodes and 300 edges together, otherwise grid. Keep
  the local Cytoscape lookup lazy. A matching topology alone cannot authorize
  a cached renderer: its result and container must still be current. Retire tap
  callbacks before destroying the instance. The dashboard publishes the active
  handle for existing consumers and retains the keyboard-accessible Table view.
- [Research evidence](RESEARCH_EVIDENCE.md) is an optional, local-only reader.
  Keep the producer and validator's closed code sets, totals and limits in sync.
  Test with actual CLI bytes and the authenticated browser file picker; never
  load a research checkout by default or add a server-side file picker.
- Components use the existing auth-wrapped fetch behavior. Do not replace it with
  an unwrapped native fetch or a new generic client during a file extraction.
- Do not move CSS with JavaScript unless the cascade and real browser layout are
  separately tested. Graphs, maps, IDs, data-access attributes and warnings remain
  product behavior, not refactoring details.

A new static asset needs exact registration in both `ALLOWED_STATIC_FILES` and
`security.policy.PAGES`, in addition to its HTML reference. Do not expand access
with a wildcard or make the asset anonymous. The maintenance regression tests
verify actual authenticated serving, bytes and JavaScript MIME for each role.

## Test design

Prefer direct imports of actual leaf modules and actual UI factories. Do not copy
production logic into fixtures or cut functions out of a large JS file by finding
comments, neighboring function names or closing braces.

Some existing tests intentionally patch runtime boundaries or install deterministic
race barriers. Those are not interchangeable with brittle source-layout assertions.
Keep them unless an equivalent behavior test demonstrates the same boundary.

For a behavior-preserving refactor:

1. Characterize the old behavior, including limits, error/legacy cases and input
   mutation. These tests should pass on the old implementation.
2. Add a failing contract for the new isolation boundary (direct import, explicit
   factory, injected owner or one shared implementation).
3. Implement the separation without changing the characterized behavior.
4. Run the existing integrations, then the canonical suites.

A lock-outside assertion must test availability from another thread. Reacquiring
an `RLock` on the holding thread proves nothing about whether the code ran inside
the critical section. Use bounded events/join and held/free controls, not sleeps.

## Commands and interpretation

Use a repository-supported Python 3.11/3.12 environment and the pinned dependency
set, including `requirements-ens.txt` when verifying ENS. Keep tool dependencies
from `requirements-ci.txt` separate from application dependencies.

```sh
make maintainability
make lint
make test
make botnet-coverage
npm run test:e2e -- --reporter=line,junit
```

`make lint` runs Ruff and the structural contracts, propagating failure from either.
The relationship branch-coverage floor includes orchestration, topology,
scoring and presentation; moving code must not remove it from coverage accounting.

For isolated checks, install dependencies outside the network boundary, then use
`scripts/ci/loopback_only.sh`. Bind `PYTHON`, a private `HOME`/`TMPDIR`, the installed
Chromium location and the CA bundle as appropriate. A package missing from an old
venv, a snap launcher blocked by dropped capabilities, or a missing browser is an
environment failure, not an excuse to skip assertions or enable external networking.

The structural checker only reads an explicit source inventory. Its line budgets
are regression ratchets, not performance measurements or a universal maintainability
score. Changes to budgets need an ownership/dependency rationale and review; do not
compress statements or move the same oversized closure intact to satisfy a number.

## Remaining debt

Remaining work includes relationship job admission and HTTP dispatch,
the Settings frontend, ConfigService
reverse dependencies, or monitor/ledger concurrency. Those require their own bounded
contracts and behavior baselines. Large files can remain where changing their owners
would introduce more risk than the present maintenance benefit.
