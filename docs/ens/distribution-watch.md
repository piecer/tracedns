# ENS IPv4 watch

1. Install `requirements-ens.txt` and set a trusted Ethereum mainnet **ENS RPC URL** in **Settings → Advanced server configuration**. The RPC provider sees the lookups.
2. In **Domain Verify**, select **ENS**. Enter the name and case-sensitive **ENS Key**, then select **hex_xor32_ipv4** under **ENS Decode**. Leave **ENS Options** empty. Selecting this decoder switches off optional VT lookups and decoder comparisons; review these before validating.
3. Click **Validate Domain**. Check the record and candidate address before choosing **Add Verified Domain**. Add each name/key pair separately. A failed check does not enable this button.
4. Wait for a scheduled scan, or preserve any unsaved edits and use **Settings → Load → Force Resolve**. Registration does not replace an open settings draft.
5. In **Status → Details**, compare the latest attempt with the retained observation. **History** shows raw text and address changes. Managed-IP history and configured new-IP notifications still apply.

Use an ASCII `.eth` name up to 128 characters with labels of 1–63 letters, digits or internal hyphens. Keys are 1–64 ASCII letters, digits, dots, underscores or hyphens. Node, resolver, XOR and decoder option overrides are not supported. The decoder is ENS-only. For `/domain-precheck`, omit `ens_rpc_url`: the saved provider is shown as `ens:1`. For a read-only CLI check use `ens_ipv6_decoder.py` with an explicit name, `--key`, `--decode-method hex_xor32_ipv4` and `--rpc`.

## Interpretation and compatibility

The watch checks the mainnet chain ID and uses one block height per attempt. A missing resolver, empty text or contract revert permits an on-chain Universal Resolver fallback through the same provider. The lookup does not follow off-chain gateways or contact the decoded address.

The decoder accepts `0x` followed by exactly eight hex digits, applies the default A-record XOR32 transform, and retains only global, non-multicast IPv4 addresses. This is not authentication or a reachability test. The record does not establish a service, port or purpose.

Existing entries need no edits. The original decoder ID remains valid in saved settings. History keeps the same name/key storage identity. Older annotations are checked on load and replaced in memory by the source name and exact key (`ens_watch.name`, `ens_watch.text_key`). Loading alone does not rewrite files or create a change event.

`domain_meta.ens_watch_attempt` is separate from the last valid observation. A failed lookup or invalid record is not a withdrawal or a fresh sighting. A retained address may be stale. Changing providers takes the previous observations out of the live view. Protect the local history directory like the configuration: internal snapshots are indexed by provider URL. An invalid source binding or address inconsistent with the record follows the corrupt-history quarantine path.

## Offline regression

With ENS dependencies installed, use `make security-regression` and `npm run test:e2e -- tests/e2e/rpc-tracking.spec.js -g 'ENS IPv4'` in the [isolated test setup](../TESTING.md). The browser uses a loopback provider and synthetic records.
