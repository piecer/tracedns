# ENS distribution watch · be4f66c1

Use this watch to track changes in the address advertised for a second-stage download, separately from the address advertised for command and control. It does not detect an initial infection or prove that a download occurred.

## Enable the watch

1. Install `requirements-ens.txt` in the interpreter running TraceDNS. As an administrator, save a trusted Ethereum mainnet endpoint under **Settings → Advanced server configuration → ENS RPC URL**. The RPC provider can see the lookups. Do not use a URL from a sample.
2. As an operator or administrator, open **Domain Verify** and choose **Payload distribution · infectedchink.eth**. The preset only fills the form. It clears the previous result and switches off optional VT and decoder comparisons.
3. Click **Validate Domain**. Check the role, address and record before choosing **Add Verified Domain**. Repeat separately for **C2 · chinkon.eth** if needed. A failed validation does not authorize registration through this button.
4. Wait for a scheduled scan. To request an immediate scan, preserve any unsaved settings edits first, choose **Settings → Load**, wait for the saved targets to appear, then choose **Force Resolve**. Registration does not replace an open settings draft.
5. Under **Status → Details**, compare the last attempt with the retained observation. Open **History** for changes to the raw record and decoded address. Existing managed-IP history and configured new-IP notifications apply. Review any automatic enrichment and external notification policies before enabling them for unconfirmed indicators.

For manual configuration, add only the desired entries to the existing `domains` array. Do not replace other targets. This also allows monitoring a temporarily unavailable record without seeding an IP.

```json
[
  {"name":"infectedchink.eth","type":"ENS","ens_text_key":"your_public_ip","ens_decode":"be4f66c1_ipv4"},
  {"name":"chinkon.eth","type":"ENS","ens_text_key":"your_public_ip","ens_decode":"be4f66c1_ipv4"}
]
```

The key is case-sensitive. Do not set a node, resolver, XOR or decoder option override. This profile is not an SNS decoder. For `/domain-precheck`, omit `ens_rpc_url`: this watch only uses the saved provider and displays it as `ens:1`. The read-only CLI uses the same name, `--key your_public_ip`, `--decode-method be4f66c1_ipv4` and an explicit `--rpc`; a CLI observation does not register a monitor.

## Interpret the evidence

The following are historical observations from the supplied `26.12.14_MALWARE.md`, §§5 and 8 (December 11, 2026 KST, block 26,603,499), **not live results**. The report is not needed at runtime.

| Source | Reported IPv4 | Candidate role from sample code | Report-only TCP ports |
| --- | --- | --- | --- |
| `infectedchink.eth` | `185.221.64.112` | Additional payload distribution | 80 |
| `chinkon.eth` | `31.77.229.53` | Command and control | 38242, 40053, 41409, 43659, 45909 |

The profile checks the configured RPC's mainnet chain ID and reads one block number per attempt. Registry, resolver and fallback calls use that same height. This prevents mixing successive heights; it is not a finality or authenticity guarantee. A missing resolver, empty text or contract revert allows one on-chain fallback via the [official Universal Resolver deployment](https://docs.ens.domains/resolvers/universal/) rather than the malformed address literal in the report. No off-chain gateway, host-header destination or alternate RPC from the sample is used. The watch never connects to a decoded address or downloads files.

Only a `0x` prefix followed by exactly eight hex digits is accepted. The two reported observations share a four-byte transform. A new record is interpreted relative to the reference observation, assuming the transform is unchanged. The output must be a global, non-multicast IPv4 address. There is no authenticity check: a key change or arbitrary record could produce an unrelated public IP. Check independent traffic evidence before blocking or attributing a host. Ports are contextual only and never synthesized into observed endpoints.

Each source is monitored independently. `ens_watch.role` and `candidate_tcp_ports` describe the source hypothesis; `domain_meta` carries `ens_watch_attempt` separately from the last good result. A failed read or invalid value is not a deletion or a fresh positive sighting. `invalid_watch_record` means the value failed format or address checks; `ens_wrong_chain` means the provider is not on mainnet. A retained address may be stale. This is polling, not a backfill of blockchain transactions; changes between scans may be missed.

Changing the configured RPC takes the previous provider's observations out of the live watch. Its saved snapshots remain historical evidence. Protect the local history directory like the configuration: internal snapshots are indexed by provider URL. On restart, inconsistent watch records (such as an IP that does not match its raw value or a role that conflicts with its source) follow the existing corrupt-history quarantine path rather than becoming live indicators.

## Offline regression

With the ENS dependencies installed, run `make security-regression` and `npm run test:e2e -- tests/e2e/rpc-tracking.spec.js -g 'ENS distribution'` using the [isolated test setup](../TESTING.md). The browser scenario drives the real application against a loopback RPC fixture. Its address rotation and malformed reply are synthetic tests, not new intelligence.
