#!/usr/bin/env python3
"""ENS text-record query helpers."""

from __future__ import annotations

from contextlib import nullcontext
from time import monotonic
from typing import Dict, List
from urllib.parse import urlsplit, urlunsplit

import requests

from ens_decoder import decode_ens_hidden_ips, ens_watch_target
from lookup_context import checkpoint, lookup_scope, owned_lookup, transport_timeout

try:
    from web3 import Web3
    from web3.exceptions import ContractLogicError
except Exception:  # optional dependency
    Web3 = None

    class ContractLogicError(Exception):
        pass


ENS_REGISTRY_ADDRESS = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e"
# https://docs.ens.domains/resolvers/universal/
UNIVERSAL_RESOLVER = '0xeEeEEEeE14D718C2B47D9923Deab1335E144EeEe'

ENS_REGISTRY_ABI = [
    {
        "constant": True,
        "inputs": [{"name": "node", "type": "bytes32"}],
        "name": "resolver",
        "outputs": [{"name": "", "type": "address"}],
        "payable": False,
        "stateMutability": "view",
        "type": "function",
    }
]

RESOLVER_ABI = [
    {
        "constant": True,
        "inputs": [
            {"name": "node", "type": "bytes32"},
            {"name": "key", "type": "string"},
        ],
        "name": "text",
        "outputs": [{"name": "", "type": "string"}],
        "payable": False,
        "stateMutability": "view",
        "type": "function",
    }
]


class EnsQueryError(RuntimeError):
    """Structured ENS/Web3 query exception for operator-facing diagnostics."""

    def __init__(self, code: str, message: str, *, rpc_url: str = '', ens_name: str = '', key: str = '', ens_node: str = '', resolver_address: str = '', cause: Exception | None = None):
        super().__init__(message)
        self.code = str(code or 'ens_query_error')
        self.rpc_url = _redact_rpc_url(rpc_url)
        self.ens_name = str(ens_name or '')
        self.key = str(key or '')
        self.ens_node = str(ens_node or '')
        self.resolver_address = str(resolver_address or '')
        self.cause = cause

    def to_dict(self) -> Dict[str, str]:
        out = {
            'code': self.code,
            'message': str(self),
        }
        if self.ens_name:
            out['ens_name'] = self.ens_name
        if self.key:
            out['key'] = self.key
        if self.ens_node:
            out['ens_node'] = self.ens_node
        if self.resolver_address:
            out['resolver_address'] = self.resolver_address
        if self.rpc_url:
            out['rpc_url'] = self.rpc_url
        if self.cause:
            out['cause'] = f"{type(self.cause).__name__}: {self.cause}"
        return out

    def __str__(self) -> str:
        base = super().__str__()
        # Keep concise and avoid leaking sensitive RPC URL query params.
        parts = [base]
        if self.ens_name:
            parts.append(f"name={self.ens_name}")
        if self.key:
            parts.append(f"key={self.key}")
        if self.ens_node:
            parts.append(f"node={self.ens_node}")
        if self.resolver_address:
            parts.append(f"resolver={self.resolver_address}")
        if self.rpc_url:
            parts.append(f"rpc={self.rpc_url}")
        return " | ".join(parts)


def _redact_rpc_url(value: str) -> str:
    s = str(value or '').strip()
    if not s:
        return ''
    try:
        sp = urlsplit(s)
        if not sp.scheme or not sp.netloc:
            return s[:64]
        # Hide query/fragment/token-like information.
        return urlunsplit((sp.scheme, sp.netloc, sp.path[:64], '', ''))
    except Exception:
        return s[:64]


def format_ens_error(exc: Exception) -> str:
    if isinstance(exc, EnsQueryError):
        return f"{exc.code}: {exc}"
    return f"unexpected_error: {type(exc).__name__}: {exc}"


def namehash(name: str) -> bytes:
    """Hash an ENSIP-15 name; only outer whitespace is removed, not dots."""
    if Web3 is None:
        raise EnsQueryError('dependency_missing', 'web3 package is required for ENS queries')
    node = b"\x00" * 32
    name = name.strip()
    if not name:
        return node

    try:
        from ens_normalize import ens_normalize
    except ImportError as exc:
        raise EnsQueryError('dependency_missing', 'ens-normalize package is required for ENS name queries') from exc
    labels = ens_normalize(name).split(".")
    for label in reversed(labels):
        label_hash = Web3.keccak(text=label)
        node = Web3.keccak(node + label_hash)
    return node


def decode_fake_ipv6_to_ipv4(value: str) -> str:
    prefix = "2001:db8:"
    suffix = "::1"

    if not value.startswith(prefix) or not value.endswith(suffix):
        raise ValueError(f"unexpected format: {value}")

    body = value[len(prefix): -len(suffix)]
    parts = body.split(":")
    if len(parts) != 2:
        raise ValueError(f"unexpected embedded body: {value}")

    left, right = parts
    if len(left) != 4 or len(right) != 4:
        raise ValueError(f"unexpected group width: {value}")

    hexpairs = [left[0:2], left[2:4], right[0:2], right[2:4]]
    octets = [str(int(pair, 16) ^ 0xA5) for pair in hexpairs]
    return ".".join(octets)


def parse_record(record: str) -> List[str]:
    """Backward-compatible helper using the default ENS decoder method."""
    return decode_ens_hidden_ips(record, method='ipv6_5to8_xor')


def _parse_bytes32_hex(value: str) -> bytes:
    s = str(value or '').strip().lower()
    if s.startswith('0x'):
        s = s[2:]
    if len(s) != 64:
        raise ValueError(f"invalid bytes32 nodehash length: {value}")
    try:
        return bytes.fromhex(s)
    except ValueError as e:
        raise ValueError(f"invalid bytes32 nodehash hex: {value}") from e


def _normalize_address(value: str) -> str:
    s = str(value or '').strip()
    if not s:
        return ''
    if s.lower().startswith('0x'):
        s = '0x' + s[2:]
    else:
        s = '0x' + s
    if len(s) != 42:
        raise ValueError(f"invalid resolver address length: {value}")
    int(s, 16)
    return s


class _DeadlineSession(requests.Session):
    def send(self, request, **kwargs):
        kwargs['timeout'] = transport_timeout(kwargs['timeout'])
        kwargs['allow_redirects'] = False
        try:
            response = super().send(request, **kwargs)
        except Exception:
            checkpoint()
            raise
        try:
            checkpoint()
            if 300 <= response.status_code < 400:
                raise ValueError('ENS RPC redirect refused')
            return response
        except BaseException:
            response.close()
            raise


def _owned_http_provider(rpc, timeout, session):
    # Web3 calls get_request_kwargs for EVERY HTTP attempt, including its
    # internal retry loop and RPCs issued by contract/middleware machinery.
    class DeadlineProvider(Web3.HTTPProvider):
        # Web3's CCIP gateway fetches use a different, unowned HTTP session.
        # Fail closed rather than let a resolver escape this RPC deadline.
        global_ccip_read_enabled = False

        def get_request_kwargs(self):
            kwargs = super().get_request_kwargs()
            kwargs['timeout'] = transport_timeout(timeout)
            kwargs['allow_redirects'] = False
            return kwargs

        def decode_rpc_response(self, raw_response):
            checkpoint()
            response = super().decode_rpc_response(raw_response)
            checkpoint()
            return response

    return DeadlineProvider(rpc, request_kwargs={'timeout': transport_timeout(timeout)}, session=session)


def fetch_ens_text_record(
    rpc_url: str,
    ens_name: str,
    key: str = 'ipv6',
    timeout_sec: int = 8,
    ens_node: str | None = None,
    resolver_address: str | None = None,
    *, watch_profile: bool = False, preserve_text: bool = False,
) -> str:
    # Precheck has no monitor ticket. Give both on-chain paths one shared
    # deadline there; never replace a worker's own cancellation/deadline.
    scope = nullcontext()
    if watch_profile or preserve_text:
        ens_watch_target(ens_name, key, node=ens_node, resolver=resolver_address)
        if not owned_lookup():
            deadline = monotonic() + timeout_sec
            scope = lookup_scope(lambda: False, lambda: deadline - monotonic())
    with scope, (_DeadlineSession() if owned_lookup() else nullcontext(None)) as session:
        checkpoint()
        result = _fetch_ens_text_record(rpc_url, ens_name, key, timeout_sec,
                                       ens_node, resolver_address, session=session, watch_profile=watch_profile,
                                       preserve_text=preserve_text)
        checkpoint()
        return result


def _fetch_ens_text_record(
    rpc_url, ens_name, key, timeout_sec, ens_node, resolver_address, *, session, watch_profile=False, preserve_text=False,
):
    rpc = str(rpc_url or '').strip()
    name = str(ens_name or '').strip()
    text_key = str(key or '').strip()
    node_hint = str(ens_node or '').strip()
    resolver_hint = str(resolver_address or '').strip()
    if not rpc:
        raise EnsQueryError('invalid_rpc_url', 'rpc_url is required', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)
    if not name and not node_hint:
        raise EnsQueryError('invalid_ens_target', 'ens_name or ens_node is required', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)
    if not text_key:
        raise EnsQueryError('invalid_text_key', 'text key is required', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)

    try:
        node = _parse_bytes32_hex(node_hint) if node_hint else namehash(name)
    except EnsQueryError:
        raise
    except Exception as e:
        code = 'nodehash_invalid' if node_hint else 'namehash_failed'
        msg = 'invalid raw ENS nodehash' if node_hint else 'failed to calculate ENS namehash'
        raise EnsQueryError(code, msg, rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e

    resolver_text = ''
    if resolver_hint:
        try:
            resolver_text = _normalize_address(resolver_hint)
        except Exception as e:
            raise EnsQueryError('resolver_invalid', f'invalid resolver address: {resolver_hint}', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e

    if Web3 is None:
        raise EnsQueryError('dependency_missing', 'web3 package is required for ENS queries', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)
    try:
        if owned_lookup():
            provider = _owned_http_provider(rpc, float(timeout_sec or 8), session)
        else:
            provider = Web3.HTTPProvider(rpc, request_kwargs={'timeout': max(2, int(timeout_sec or 8))})
        w3 = Web3(provider)
    except Exception as e:
        raise EnsQueryError('provider_init_failed', 'failed to initialize HTTP provider', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e
    try:
        connected = bool(w3.is_connected())
        checkpoint()
    except Exception as e:
        raise EnsQueryError('rpc_connect_check_failed', 'failed to check Ethereum RPC connectivity', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e
    if not connected:
        raise EnsQueryError('rpc_not_connected', 'failed to connect to Ethereum RPC', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)

    block = None
    if watch_profile:
        try:
            chain = w3.eth.chain_id
        except Exception as exc:
            raise EnsQueryError('rpc_connect_check_failed', 'Cannot verify Ethereum mainnet') from exc
        checkpoint()
        if type(chain) is not int or chain != 1:
            raise EnsQueryError('ens_wrong_chain', 'Ethereum mainnet is required')
        # A resolver may rotate between requests. Read one height per attempt,
        # including the fallback, rather than resolving each call at latest.
        try:
            block = w3.eth.block_number
        except Exception as exc:
            checkpoint()
            raise EnsQueryError('rpc_connect_check_failed', 'Cannot read mainnet height') from exc
        checkpoint()
        if type(block) is not int or block < 0:
            raise EnsQueryError('rpc_connect_check_failed', 'Invalid mainnet height')
    try:
        return _direct_text(w3, rpc, name, node, text_key, node_hint, resolver_hint, resolver_text, block,
                            preserve_text=preserve_text)
    except EnsQueryError as error:
        if not watch_profile or error.code not in {
                'resolver_missing', 'record_empty', 'resolver_lookup_reverted', 'resolver_text_reverted'}:
            raise
    return _universal_watch_text(w3, name, node, text_key, block)


def _universal_watch_text(w3, name, node, text_key, block):
    """One ENSIP-23 fallback through the same provider. No off-chain gateways."""
    checkpoint()
    # ens_watch_target bounds each ASCII label before the first provider call.
    wire = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.lower().split('.')) + b'\0'
    try:
        text = w3.eth.contract(abi=RESOLVER_ABI).encode_abi('text', args=[node, text_key])
        calldata = w3.keccak(text='resolve(bytes,bytes)')[:4] + w3.codec.encode(
            ['bytes', 'bytes'], [wire, bytes.fromhex(text[2:])])
        raw = w3.eth.call({'to': UNIVERSAL_RESOLVER, 'data': calldata},
                          block_identifier=block, ccip_read_enabled=False)
        checkpoint()
        result, resolver = w3.codec.decode(['bytes', 'address'], raw)
        if not int(resolver, 16):
            raise ValueError('missing resolver')
        value, = w3.codec.decode(['string'], result)
    except Exception as exc:
        checkpoint()
        raise EnsQueryError('resolver_text_failed', 'On-chain Universal Resolver failed') from exc
    if not value:
        raise EnsQueryError('record_empty', 'On-chain text record is empty')
    return value


def _direct_text(w3, rpc, name, node, text_key, node_hint, resolver_hint, resolver_text, block, *, preserve_text=False):
    call_options = {'block_identifier': block} if block is not None else {}
    if not resolver_text:
        try:
            registry = w3.eth.contract(address=w3.to_checksum_address(ENS_REGISTRY_ADDRESS), abi=ENS_REGISTRY_ABI)
        except Exception as e:
            raise EnsQueryError('registry_init_failed', 'failed to initialize ENS registry contract', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e
        try:
            resolver_addr = registry.functions.resolver(node).call(**call_options)
            checkpoint()
        except Exception as e:
            code = 'resolver_lookup_reverted' if isinstance(e, ContractLogicError) else 'resolver_lookup_failed'
            raise EnsQueryError(code, 'failed to query resolver address from ENS registry', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e
        resolver_text = str(resolver_addr or '').strip()

    if not resolver_text:
        target = node_hint or name
        raise EnsQueryError('resolver_missing', f'no resolver set for {target}', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)
    try:
        if int(resolver_text, 16) == 0:
            target = node_hint or name
            raise EnsQueryError('resolver_missing', f'no resolver set for {target}', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint)
    except EnsQueryError:
        raise
    except Exception as e:
        raise EnsQueryError('resolver_invalid', f'invalid resolver address: {resolver_text}', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_hint, cause=e) from e

    try:
        resolver = w3.eth.contract(address=w3.to_checksum_address(resolver_text), abi=RESOLVER_ABI)
    except Exception as e:
        raise EnsQueryError('resolver_contract_init_failed', 'failed to initialize resolver contract', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_text, cause=e) from e
    try:
        value = resolver.functions.text(node, text_key).call(**call_options)
        checkpoint()
    except Exception as e:
        code = 'resolver_text_reverted' if isinstance(e, ContractLogicError) else 'resolver_text_failed'
        raise EnsQueryError(code, 'failed to fetch ENS text record', rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_text, cause=e) from e

    out = str(value or '') if block is not None or preserve_text else str(value or '').strip()
    if not out:
        target = node_hint or name
        raise EnsQueryError('record_empty', f"text record '{text_key}' is empty for {target}", rpc_url=rpc, ens_name=name, key=text_key, ens_node=node_hint, resolver_address=resolver_text)
    return out
