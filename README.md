<div align="center">

# TraceDNS

Track which IP addresses a record publishes, when they change, and where else they appear.

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](#quick-start)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea44f)](LICENSE)
[![Self-hosted](https://img.shields.io/badge/deploy-self--hosted-6f42c1)](docs/security/deployment.md)
[![REST API + OpenAPI](https://img.shields.io/badge/API-REST%20%2B%20OpenAPI-0a7ea4)](docs/API.md)

[English](README.md) · [한국어](README.ko.md)

[Release notes](CHANGELOG.md) · [Deploy with Docker Compose](docs/security/deployment.md#compose)

[Quick Start](#quick-start) · [Monitor your first domain](#monitor-your-first-domain) · [Investigate an IP list](#inside-botnet-ip-analysis) · [REST API](#rest-api-and-external-clients) · [Troubleshooting](#troubleshooting)

</div>

TraceDNS is a self-hosted web dashboard for monitoring DNS and investigating IP
addresses. For example, if a TXT record starts publishing a different address,
you can open that target's history, compare the recorded values and see which
other monitored targets have reported the same IP. A shared IP is a lead, not
proof that the targets have the same owner.

Start with an ordinary DNS A record. [Other supported sources](#decoders-and-advanced-target-types)
include encoded TXT records, blockchain names (ENS and SNS), signed DHT records
and a specific Polygon RPC profile. No API key is needed for the DNS walkthrough.

<p align="center">
  <img src="docs/images/dashboard.png" alt="TraceDNS dashboard showing synthetic monitoring examples" width="880">
</p>

*Status view from a local instance with synthetic data and no integrations. A fresh install starts empty.*

## Quick Start

These commands start a dashboard on **your own machine**. Use a Linux shell
(including WSL), Python 3.12 or 3.11 with `venv`, and a browser. You don't need
Node.js, an API key or a running DNS resolver to reach the sign-in screen.

### 1. Install in a fresh checkout

From an empty working directory, run `git clone https://github.com/piecer/tracedns.git`,
then the commands below. If you already have a fresh checkout, start in its parent
directory. Use `python3.11` in place of `python3.12` if needed. For an existing
deployment, keep its environment and state separate; this is not an upgrade procedure.

```bash
cd tracedns
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-bootstrap.txt
python -m pip install -r requirements.txt
```

### 2. Create the local configuration and administrator

Use the empty starter configuration, not a live deployment's files. If
`dns_config.json` or `local-security/` already exists, stop and use a fresh
checkout. `cp -n` does not replace an existing configuration.

```bash
cp -n dns_config.json_example dns_config.json
# Password is prompted, never passed in an argument.
python -m security.cli --db ./local-security/auth.sqlite bootstrap admin
```

Enter the same password twice (12–128 characters). Continue when you see
`Account operation completed.` The server must use the same account database below.

### 3. Start the local dashboard

```bash
python dns_monitor.py \
  --config dns_config.json \
  --security-db ./local-security/auth.sqlite \
  --http-host 127.0.0.1 --http-port 8000 --insecure-http
```

Open [http://127.0.0.1:8000](http://127.0.0.1:8000) and sign in as `admin`.
An empty **Status** view is the expected result: nothing is being monitored yet.
Leave the terminal running; Ctrl+C stops the server. To start it again, activate
the same virtual environment and repeat step 3, not the account bootstrap.

**For remote access**, use an [HTTPS reverse proxy](#multi-user-access-and-deployment).
Do not expose the example's plaintext listener to the network.

<a id="an-investigation-from-start-to-finish"></a>

## Monitor your first domain

Choose a hostname you control or are authorized to query and whose IPv4 address
you know. For this first check, use its **A record**: it contains the address
directly, so there's nothing to decode.

1. In **Settings → Domain settings → Advanced server configuration**, enter your
   DNS resolver under **Servers**, then click **Save**. Keep `127.0.0.1` only if
   a resolver runs there. The starter polling interval is 60 seconds.
2. In **Domain Verify**, enter the hostname, select **Record Type → A** and leave
   **A Decode** at `none`. Uncheck **Include VT score** and **Try all decoders**.
   Click **Validate Domain**. Under **DNS server results**, compare the returned
   address with the one you expect. Validation queries the resolver but does not
   add the domain to monitoring.
3. Click **Add Verified Domain** to start monitoring it. After a polling cycle,
   open **Status → Details** for that target. The raw values show what the resolver
   returned; **History** lets you see when TraceDNS observed a change.
4. Open **All IPs** to see which monitored targets reported that address. Use
   [Botnet IP Analysis](#inside-botnet-ip-analysis) if you want to compare a list
   of addresses rather than inspect one target's history.

## Inside Botnet IP Analysis

Use this screen when you have several IPs and want to know **what evidence links
them**. The name of the screen is not a verdict about the IPs you enter.

1. Paste your addresses into **Input IP list**, separated by spaces, commas or
   newlines (up to 10,000 unique IPs). Leave **Analysis profile** on **Balanced**
   and click **Analyze Relationships**.
2. Check **Coverage** before interpreting the results. Open **Table → Show pairs**
   and inspect a pair: did the same monitored domain report both addresses, or
   do they merely share a hosting provider? Missing DNS history or VirusTotal
   data limits what the analysis can tell you.
3. Use **Graph** to follow connections and **Export JSON** to keep the result.
   A cluster can include IPs linked through an intermediary; it does not mean
   every pair has a direct link, or that any host is infected.

Inspecting a pair or cluster reads cached evidence. **Analyze cluster** starts
per-IP enrichment, and selecting a country on the **Map** reruns the analysis.
If a rerun fails, the previous successful result and its export are marked stale.

For offline comparison, open **Research evidence** in this workspace and choose a
[locally generated report](docs/RESEARCH_EVIDENCE.md). It separates changes between
CSV editions from matches in a saved status export. It does not upload the file,
register targets or change relationship scores. A match does not prove activity.

## Scope and limits

TraceDNS is an observation and investigation tool, not an endpoint protection
agent or a replacement for network telemetry.

- **It does not establish infection.** A decoded IP, shared ASN, certificate or
  cluster alone does not prove malware activity or common ownership.
- **It is not entirely passive.** Live monitoring sends queries to the selected
  DNS resolvers, naming-service providers, DHT peers or RPC services. Enabled
  enrichment and notifications contact their respective external services.
- **DHT and RPC observation is not payload execution.** These paths do not run
  malware or connect to the recovered C2 endpoints. DHT tracking is read-only;
  the RPC target supports a specific profile, not arbitrary contract crawling.
- **A missing result is not a clean bill of health.** Timeouts, unavailable
  enrichment and resource limits can leave gaps. In particular, a failed DHT
  attempt is kept separate from the last confirmed signed record.
- **AI assistance is not a detector.** The API and `SKILL.md` support external
  tooling. Separate, disabled-by-default [AI assistance](docs/LOCAL_AI.md)
  can propose decoder candidates or explain selected evidence; it cannot change
  deterministic verdicts or automatically apply changes. Its qualification status
  and operational limits are explicit in that guide.

Use only targets and services you are authorized to query. Start with the empty
example configuration, review outgoing-service settings and keep credentials out
of shared exports and repository commits.

## Multi-user access and deployment

TraceDNS requires a local account database. Create the first administrator from
the server console, then put the application behind an HTTPS reverse proxy.
The commands below are an example for a new deployment; they do not configure
the proxy or its certificate.

```bash
# Create the initial local administrator; password is prompted, never an argument.
.venv/bin/python -m security.cli --db /var/lib/tracedns/security/auth.sqlite bootstrap admin
# Start behind an HTTPS reverse proxy.
.venv/bin/python dns_monitor.py --security-db /var/lib/tracedns/security/auth.sqlite --http-host 127.0.0.1 --public-origin https://tracedns.example --trusted-proxy 127.0.0.1
```

| Role | Access |
| --- | --- |
| `admin` | Manage accounts, integrations, audit exports and monitoring. |
| `operator` | Manage monitored targets and run analyses. |
| `viewer` | Read stored observations without initiating external lookups. |

The server checks permissions on every API request. Audit records cover login,
account/configuration changes, denied requests and analysis/force-resolve outcomes.
Passwords, session tokens, API keys, webhooks and credential-bearing URLs are
excluded from responses and audit events.

Automatic refresh does not reset the idle timer. Failed logins and anonymous
denials are sampled; a successful login and protected actions still require audit.
For a host with an HTTPS reverse proxy, [Docker Compose](docs/security/deployment.md#compose)
runs the same monitor with one persistent volume. Keep the Python setup for
local use or host-only integrations. Check the application version with
`python dns_monitor.py --version`. See the [deployment guide](docs/security/deployment.md) for systemd,
`GET /healthz`, proxy configuration, account recovery and consistent backups.

<details>
<summary>Exception: plaintext HTTP on a strictly trusted wired LAN</summary>

For a strictly trusted wired LAN only, `--insecure-http --allow-insecure-remote-http --http-host 10.0.0.2 --public-origin http://10.0.0.2:8000` explicitly permits plaintext remote HTTP. Do not use it over Wi-Fi, VPN/shared networks, or the Internet: credentials and sessions are not TLS-protected.

</details>

## Using the dashboard

| Screen | Use it to |
| --- | --- |
| **Status** | Review current target observations and managed/decoded IPs. |
| **All IPs** | Browse aggregated IPs with pagination and optional VirusTotal enrichment. |
| **Valid IPs** | View the syntactically valid IP subset. “Valid” does not mean safe or reachable. |
| **Query** | Look up an IPv4 address or search for text in current values and listed targets' history. Operator/admin searches can also query MISP if configured. |
| **Domain Verify** | Check a target and compare decoding results before monitoring it. |
| **Domain Analysis** | Review monitored domains' IP, ASN and country statistics for the current page, plus each domain's NXDOMAIN lifecycle status. |
| **Botnet IP Analysis** | Investigate IP relationships. Shared infrastructure or a cluster is not proof of infection. |
| **Settings** | Manage targets, resolvers, polling intervals, integrations, custom decoders and admin AI provider settings. |
| **Delivery** | See pending and acknowledged totals, then check each channel's latest result and recent failures. |

VirusTotal requests use the available page/budget controls. Increase VT workers
or budgets only with your API quota in mind. `max_workers` (or `--max-workers`)
controls parallel target queries; it is separate from the VT controls.

Settings displays each monitoring target as a searchable card with its full,
wrapping domain name, record type, registration time, and last configuration
change. Expand **View / edit configuration** for type-specific decoder fields
and ENS node/resolver values. Filtering never removes hidden targets from a
save. Failed saves retain the draft; **Load** reloads the saved configuration.

<details>
<summary>What the target dates mean</summary>

Dates describe registration/configuration changes **in TraceDNS**, not WHOIS
registration, domain expiry, or changes to resolved DNS answers. They are stored
as UTC ISO timestamps and displayed in the browser's local timezone. Existing
entries without metadata show **Not recorded**; their original dates are never
inferred from a restart, file mtime, or first observation. New registrations via
`POST /config` record both dates; unchanged saves, list reordering, and changes
to global server/interval settings leave per-target dates unchanged. Removing
and re-adding a target starts a new registration. Renaming a target or changing
its ENS/SNS identity or DHT public key is likewise a new registration. Direct file edits are not
tracked and cannot be used to reconstruct historical dates.

</details>

## Configuration

Most users can configure TraceDNS through **Settings**. The saved file is
`dns_config.json`; keep its programmatic keys unchanged.

To monitor the same name under multiple record types, add separate [DNS views](docs/DNS_VIEWS.md)
for A, TXT or AAAA. Each view needs a `resolver_group_id` and `resolver_servers` drawn from
explicitly approved servers. Keep the original row to preserve its history. To compare two
saved internal DNS logs without starting monitoring, use [passive DNS comparison](docs/PASSIVE_DNS.md).

| Key | Purpose |
| --- | --- |
| `domains` | Targets to monitor, including their type and decoder options. |
| `servers` | DNS resolvers to query. |
| `interval` | Polling interval in seconds. |
| `max_workers` | Parallel query worker limit. |
| `ens_rpc_url` | Ethereum RPC endpoint used for ENS lookups. |
| `custom_decoders` | Custom decoder definitions saved through the UI. |
| `alerts` | Teams, MISP and VirusTotal settings. |
| `domain_metadata` | Server-managed registration/change timestamps; client-supplied metadata is ignored. |
| `local_ai` | Optional AI provider settings. Leave disabled unless you intend to send selected evidence to the configured provider. |

The `alerts` object includes `teams_webhook`, `misp_url`, `api_key`,
`push_event_id`, `vt_api_key`, `vt_cache_ttl_days` and optional
`misp_remove_on_absent` (default `false`). Treat this file as sensitive.

When updating targets, submit the complete `domains` list. Read and merge existing
settings before saving: removing a target deletes its active history JSON, not the IP archive or quarantine. Use the API's
revision checks to avoid overwriting someone else's changes.

**Optional integrations:** To enrich IPs with VirusTotal, an administrator can
add a key in **Settings → Alert integrations**. For country lookup without VT
coverage, point `GEOIP_MMDB_PATH` or `geoip_mmdb_path` at a MaxMind `.mmdb` file.
For notifications, see [Alerts and delivery](#alerts-and-delivery). For decoder
suggestions and evidence explanations, see [AI assistance](docs/LOCAL_AI.md).

## Decoders and advanced target types

For transformed A records, target details and History separate managed IPs from the original DNS answer. A raw-only change does not trigger an IP alert. Up to 256 distinct addresses are retained per answer. Larger sets show a count; older records without evidence are not empty answers.

Start with the record type and decoder that match the source you are examining.
Decoding an IP is not a reachability check or a malware-family attribution.

| Type | Setup |
| --- | --- |
| A | Optional `a_decode`, such as `xor32_ipv4`, and `a_xor_key`. |
| TXT | Select `txt_decode` from the built-in methods or preview a custom decoder. |
| ENS | In the active environment, run `python -m pip install -r requirements-ens.txt`. Set `ens_rpc_url` and select the exact text key and decoder. |
| SNS | Select the SNS target type and its record/decoder settings. |
| DHT | Supply a public key to observe signed records. Failed, stale or conflicting attempts do not erase last-confirmed IPs. See the [DHT guide](docs/DHT_TRACKING.md). |
| RPC | Select the supported Polygon AES-128-GCM profile. C2 IP:port is kept separate from relay/download/mining roles. No ENS setup or C2 connection is used. See the [RPC guide](docs/RPC_TRACKING.md). |

Custom decoders use a constrained list of steps, such as `regex`, `base64`,
`urlsafe_b64` and `xor_hex`, rather than arbitrary code. **Preview** a decoder
before registering it. The UI can save, edit and delete these definitions.

<details>
<summary>TXT pseudo-IPv6 decoder and A-record options</summary>

- For pseudo-IPv6 TXT lists, choose `ipv6_last4_xor_6b9e3f2a`. This built-in decodes
  each IPv6 carrier's final four bytes (big-endian) with XOR `0x6B9E3F2A`.
  It accepts the complete `[IPv6|IPv6|...]:digits` format with zero middle
  32 bits, at most 256 tokens and 16,384 characters per TXT record. The
  suffix must contain 1–5 ASCII digits; its meaning is unknown, so it is
  preserved in the raw TXT and **never promoted to a port**. Malformed or
  oversized records yield no decoded IPs (no partial-record results).
  Valid records are decoded independently and their IPv4 candidates are
  deduplicated/sorted. No domain allowlist or malware-family attribution
  is implied. Select `TXT` and this decoder in Domain Verification or
  Settings; it is also included in decoder analysis. Example domain entry:
  `{"name":"replace-with-your-target.invalid","type":"TXT","txt_decode":"ipv6_last4_xor_6b9e3f2a"}`.
  Replace the placeholder with a target you explicitly intend to monitor.
- A domains: `a_decode` (e.g. `xor32_ipv4`) and optional `a_xor_key` (hex/int/dotted-byte format)
- Select `ipv4_1423` to reorder IPv4 octets from `a.b.c.d` to `a.d.b.c` without a key.

</details>

<details>
<summary>ENS text keys, decoder options and a configuration example</summary>

- ENS domains: `ens_text_key`, `ens_decode`, and optional `ens_options`. Use
  `ipv4_literals` when a case-sensitive text record such as `Host` contains
  plain IPv4 infrastructure. `ROL3210_decode` accepts `segment` (`5to8`, the
  backward-compatible default, or `last4`) and `key_u32` options. Bracketed
  records with a shared `]:port` suffix expose `decoded_endpoints` alongside
  `decoded_ips` in current results and history.

Example for monitoring a plain IPv4 ENS record:

```json
{
  "ens_rpc_url": "https://<mainnet-rpc>",
  "domains": [
    {
      "name": "replace-with-your-target.invalid",
      "type": "ENS",
      "ens_text_key": "Host",
      "ens_decode": "ipv4_literals"
    }
  ]
}
```

Replace the reserved placeholder with your explicitly selected ENS target.
Observed names and original records are preserved in `docs/ens/`; deployment
examples are not a target subscription. Do not rename config keys.

</details>

<details>
<summary>Standalone ENS decoder: command-line reference</summary>

Use `ens_ipv6_decoder.py` to read an ENS text record (default key: `ipv6`) via an Ethereum RPC endpoint and decode values into IPv4s with selectable ENS decode methods.

```bash
python3 ens_ipv6_decoder.py "$ENS_NAME" --rpc "$ENS_RPC_URL"
```

Set `ENS_NAME` and `ENS_RPC_URL` to an explicitly selected target and RPC URL.
Existing callers that supplied only `--rpc` must add the name or `--ens-node`;
RPC-only invocation exits with status 2 before any query. If both name and
node are supplied, the explicit node takes precedence (the name is a label).

Target and optional flags:

- `ens_name` positional arg or `--ens-node` is required; there is no default target.
- `--key <text-key>` to read another ENS text key
- `--decode-method <method>` to choose ENS decode method (default: `ipv6_5to8_xor`)
- `--ens-node <bytes32>` to query a raw ENS nodehash instead of `namehash(ens_name)`
- `--ens-resolver <address>` to query a resolver contract directly instead of looking one up in the ENS registry
- `--ens-options <json>` decoder options JSON object (ex: `{"xor_byte":"0xA5"}`)
- `--xor-byte <byte>` legacy shortcut (mapped to `ens_options.xor_byte` when `--ens-options` is not set)
- `--raw-only` to print only raw ENS text

Notable ENS methods:

- `ipv6_last4_xor32_le_v1` (ENS only): explicitly select the low-byte-first format, exact text key and `ens_options.key_u32` (unsigned 32-bit integer or `0x` plus eight hex digits). A `parked` record is valid but has no managed address. A `candidate` is not authenticated. Invalid replies do not withdraw prior observations. Existing `ipv6_last4_xor32` settings are unchanged.
- `hex_xor32_ipv4`: enter an ENS name and case-sensitive text key in **Domain Verify** to monitor changes in a four-byte hex record. Existing entries need no edits. [Setup and limitations](docs/ens/distribution-watch.md).
- `ipv4_literals`: extract valid plain IPv4 literals from an ENS text record, including values embedded in URLs.
- `ipv6_5to8_xor`: take IPv6 bytes 5:8 and XOR each byte into an IPv4.
- `ROL3210_decode`: apply the board-supplied nibble-swap/rotate/key transform. It uses IPv6 bytes 5:8 by default for the existing betavpn `network` cluster.
- `ipv6_last4_xor32`: decode the final four IPv6 bytes with a configurable 32-bit XOR key. Set `plain_ipv4=true` to include plain IPv4 literals and `suffix_is_port=false` when trailing metadata must not be promoted to endpoints.
- `sha256_hmac_xor`: authenticate an encrypted ENS record with truncated HMAC-SHA256, then recover its IPv4 and port using a SHA-256 XOR stream. Requires `ens_options.key_hex` (raw key bytes as hex); `marker` defaults to `1488:`. Failed authentication yields no managed IPs/endpoints. See [configuration, limits and preserved evidence](docs/ens/sha256-hmac-xor-decoder.md).
- `betavpn_network_full`: compatibility alias for the same transform, kept for cluster-specific traceability and older configs.

Exact decoder corpora are preserved under `docs/ens/` for traceability and
regression testing. For a record written to an off-name nodehash, set `ens_node`
and optionally `ens_resolver` alongside the exact text key and decoder. This
queries the transaction's node rather than assuming `namehash(name)`. See the
[preserved ENS examples](docs/ens/) for source-specific values.

</details>

## Alerts and delivery

- Configure a Teams webhook or MISP destination in **Settings** to receive new-IP
  notifications. Messages include local-time timestamps and cycle summaries.
- New-IP alerts are batched after a full resolve cycle. Queue admission is not
  delivery confirmation; use **Delivery health** and **Delivery diagnostics** to
  inspect progress and failures.
- Removed IPs have a 24-hour grace period. A return during the suppression window
  does not generate another new-IP alert; previously unseen IPs remain eligible.
- Admins can deliberately **Resend current IPs** from a saved target card: select
  Teams/MISP, preview the complete saved managed-IP list, then confirm. This does
  not perform a live lookup or clear history. After an uncertain outcome, check
  diagnostics and the destination rather than blindly retrying.

Read the [resend guide](docs/DELIVERY_RESEND.md) before using manual resend, and
the [delivery diagnostics guide](docs/DELIVERY_DIAGNOSTICS.md) when investigating failures.

History shows the latest 1,000 changes per target and warns when older changes
may be missing. `<config-path>.history/ip_history.sqlite` keeps first/last seen
and counts for managed IPs and IPv6 addresses in AAAA answers. It does not store
raw events or backfill earlier observations.
Lock-deferred counts are merged from `ip_history_pending.sqlite`. Back up both databases together.
Removing a target leaves those counts and any quarantined `.corrupt-*` files
on disk. See [retention, queries and recovery](docs/security/deployment.md#history).

If a target's history JSON cannot be saved, TraceDNS can keep a private copy and
restore the exact document on restart without resending alerts. A copy is not
guaranteed if both writes fail. See [history recovery and its limits](docs/DELIVERY_CONTRACT.md#recovering-a-failed-raw-history-save).

<details>
<summary>Removal grace, reappearance suppression and persistence</summary>

- Removed IPs have a 24-hour grace period. TraceDNS keeps the pending removal
  across restarts, sends the removal alert only if the IP remains absent for
  the full period, and suppresses a new-IP alert when it returns during that
  window.
- Reappearance suppression is also retained independently for each target and
  provider/decoder configuration: when an observed IP leaves that target's
  managed-IP set, its return is suppressed for 24 hours from that disappearance,
  even if another query fails or the observation comes from a forced subset.
  Repeated empty observations do not extend the deadline; a return followed by
  another disappearance starts a new window. This is not a 24-hour cooldown from
  the last alert. Previously unseen IPs remain eligible for normal alerts.
- Suppression is persisted in `<config-path>.history/delivery.sqlite`
  (`dns_config.json.history/delivery.sqlite` by default) and survives clean or
  unclean restart. It does not authorize
  removal: only a valid complete full scan can start or expire removal grace.
  Existing databases gain the suppression table on startup without resetting
  pending notifications or removal timers; already-lost disappearance timestamps
  cannot be reconstructed retroactively.
- Independent suppression is bounded to 8,192 target/configuration/IP entries
  and 2 MiB of encoded metadata. Overflow preserves existing entries and exposes
  incomplete tracking in delivery health; observation continues, but suppression
  cannot be guaranteed for entries that could not be retained.

</details>

## REST API and external clients

External tools can use the versioned `/api/v1` API without changing the existing UI.
It shares the same session/CSRF authentication, roles, audit trail and monitoring state.
Read observations/history, update monitored targets with revision checks, request
resolution, run asynchronous relationship analysis, and manage settings/decoders/accounts
with the appropriate role. No unauthenticated or remote shell interface is added.

- External LLM: [agent instructions](SKILL.md) · [session examples and job ownership](docs/API.md#agent-workflows).
- API/authentication/workflow reference: [`docs/API.md`](docs/API.md).
- Machine-readable contract: [`docs/openapi.json`](docs/openapi.json), also served at
  `GET /api/v1/openapi.json` after login; discovery is `GET /api/v1`.
- Standalone Python client: `scripts/tracedns_api.py` (stdlib only; HTTPS remotely).

Set `TRACEDNS_BASE_URL` to the public HTTPS origin and `TRACEDNS_USERNAME` to a
dedicated account. Supply `TRACEDNS_PASSWORD` via your secret manager, or enter it
at the hidden prompt for interactive use; never put passwords in command arguments.

```bash
python3 scripts/tracedns_api.py GET /
python3 scripts/tracedns_api.py GET '/results?aggregate=1'
python3 scripts/tracedns_api.py GET '/ips?include_vt=0&limit=100'
```

The client handles login, cookies, CSRF and logout. Each CLI call ends its session.
Keep one `TraceDNSClient` session for VT and AI jobs, including polling and cancellation;
a new login cannot retrieve them. External API control does not require enabling AI assistance.
Use `include_vt=0` on stored-only IP and domain queries. `GET /domain-analysis` defaults to VT on.

Removing a target from the full `domains` list deletes its active history JSON, not the IP archive or quarantine; read/merge/verify instead of blindly
overwriting configuration. Queued work is not completed work.

## Development and tests

<details>
<summary>Run the test suite and browser tests</summary>

Follow the [validation guide](docs/VALIDATION.md) to prepare separate application
and tooling environments, plus Node.js and Chromium for the frontend tests.
Node.js is required by `make test` and `make botnet-coverage`, not just `make e2e`.
Install `requirements-dev.txt` on top of the chosen runtime for pytest and coverage;
`requirements-ci.txt` supplies Ruff. See [test targets](docs/TESTING.md) for
local feedback, PR test selection and failure diagnostics. Past plans are [archived](docs/archive/README.md).
Use the candidate Python environment and put Ruff on `PATH`, or pass its path as
`make lint RUFF=/path/to/tools/bin/ruff`.

From the project root, run test bodies through the Linux loopback-only wrapper:

```bash
bash scripts/ci/loopback_only.sh make test
make lint
bash scripts/ci/loopback_only.sh make security-regression
bash scripts/ci/loopback_only.sh make botnet-coverage
```

`make test` runs the Python suite and its frontend contract tests.
`make security-regression` replays preserved evidence without querying live
indicators. `make botnet-coverage` measures coverage with branch tracking enabled
and enforces separate 80% floors for relationship analysis and history/security.

For browser tests, `make e2e` combines npm/browser installation and Playwright
execution. To keep downloads separate from test traffic, install the dependencies
first, then run `bash scripts/ci/loopback_only.sh npm run test:e2e` as shown in the
validation guide. The wrapper refuses to fall back to host networking.

Passing the fixed regression corpus does not measure detection rates on unseen
infrastructure. Keep test state separate from a running deployment's configuration,
history and account database.

</details>

## Troubleshooting

| Symptom | First check |
| --- | --- |
| The dashboard is empty | The starter config has no targets. Add an explicitly selected target and check its latest lookup status. |
| DNS lookups fail after setup | The sample resolver is `127.0.0.1`. Set a working resolver unless you run one locally. |
| Startup refuses the account database | Bootstrap the first administrator and use the same `--security-db` path when starting the monitor. |
| Another computer cannot open the dashboard | The local example binds to loopback. Configure an HTTPS reverse proxy instead of exposing plaintext HTTP. |
| ENS support is unavailable | Install `requirements-ens.txt` in the interpreter environment that runs TraceDNS, then check the RPC URL and exact text key. |
| A notification is queued but not received | Check delivery health/diagnostics and the saved integration settings. Do not treat queued or unknown as delivered. |

## Documentation

| Guide | Contents |
| --- | --- |
| [Deployment and accounts](docs/security/deployment.md) | HTTPS, roles, audit, account recovery and backups. |
| [REST API](docs/API.md) / [OpenAPI](docs/openapi.json) | Authentication, requests, response contracts and external clients. |
| [AI client instructions](SKILL.md) | How an external agent should use the API safely. This is not an embedded LLM analysis engine. |
| [Experimental AI assistance](docs/LOCAL_AI.md) | Native Ollama/compatible provider selection, live UI settings and outbound Bearer, explicit proposals/explanations, privacy, ownership and unsettled-provider recovery. |
| [DHT tracking](docs/DHT_TRACKING.md) | Public-key targets, signed records, retained state and lookup limits. |
| [RPC tracking](docs/RPC_TRACKING.md) | Polygon configuration tracking and an offline decoder example. |
| [Console views](docs/VIEW_PRESENTATION.md) | Result/detail/advanced workflow, count scopes, draft ownership, cancellation and UI limits. |
| [Delivery diagnostics](docs/DELIVERY_DIAGNOSTICS.md) / [resend](docs/DELIVERY_RESEND.md) | Notification state, failures and deliberate duplicate sends. |
| [ENS decoder evidence](docs/ens/) | Decoder-specific setup and preserved source records. |
| [Validation](docs/VALIDATION.md) | Test environments, network isolation and promotion checks. |

## Contributing

Contributions are welcome. Please open issues or PRs with focused changes. When editing or translating user-facing strings, avoid renaming programmatic keys in `dns_config.json`.

## License & Authors

This repository is maintained by the project owner and distributed under the [MIT](LICENSE) license.
