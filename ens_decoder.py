#!/usr/bin/env python3
"""ENS text-record decoders.

This module mirrors TXT/A decoder architecture with a small registry so
ENS decoding logic can be selected per-domain and extended over time.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import ipaddress
import re
from typing import Any, Callable, Dict, List

from a_decoder import decode_a_xor32_ipv4

try:
    import tracedns.ens_record_evidence as record_evidence
except ModuleNotFoundError as exc:
    # Spawned workers may see the legacy checkout package before the inner one.
    # Only retry the missing leaf, never a missing dependency inside it.
    if exc.name != 'tracedns.ens_record_evidence':
        raise
    from importlib import import_module
    record_evidence = import_module('tracedns.tracedns.ens_record_evidence')


ENS_DECODE_METHODS: Dict[str, Callable[..., List[str]]] = {}
WATCH_METHOD = 'hex_xor32_ipv4'
RECORD_METHOD = record_evidence.METHOD
# SHA-256 of the retired, sample-derived decoder ID. Match only that exact
# spelling on input, without advertising it or rewriting saved settings.
_LEGACY_WATCH_ID = '064c2d4fd161bc958bf7361b72cedc80c7a93a33c2876e45b25e4f02834fab4c'
_IPV6_CANDIDATE_RE = re.compile(r"[0-9A-Fa-f:]{2,}")
_IPV4_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_]|\.(?=\d))"
)
_COMMON_PORT_RE = re.compile(r"\]\s*:\s*(\d{1,5})\s*$")


def canonical_ens_method(method):
    if (isinstance(method, str) and len(method) == 13 and method.isascii()
            and hashlib.sha256(method.encode('ascii')).hexdigest() == _LEGACY_WATCH_ID):
        return WATCH_METHOD
    return method


def ens_decode_register(name: str):
    """Decorator to register ENS decode methods."""
    def deco(fn):
        ENS_DECODE_METHODS[name] = fn
        return fn

    return deco


def strict_decoder_options(value):
    """Parse admission input, without the legacy decoder's tolerant defaults."""
    # Historical empty form controls mean no options. JSON text must actually
    # encode an object: notably the text "null" is not an empty form control.
    if value is None or (type(value) is str and not value.strip()):
        return {}
    if type(value) is str:
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            raise ValueError('decoder options must be a JSON object') from None
    if type(value) is not dict:
        raise ValueError('decoder options must be a JSON object')
    return dict(value)


def parse_ens_options(value: Any, legacy_xor_byte: Any = None, strict: bool = False) -> Dict[str, Any]:
    """Parse ens_options from dict/JSON text and merge legacy XOR byte if present."""
    options: Dict[str, Any] = {}
    if isinstance(value, dict):
        options = dict(value)
    elif isinstance(value, str):
        raw = value.strip()
        if raw:
            try:
                parsed = json.loads(raw)
            except Exception as exc:
                if strict:
                    raise ValueError('ens_options must be a valid JSON object') from exc
                parsed = None
            if parsed is not None:
                if not isinstance(parsed, dict):
                    if strict:
                        raise ValueError('ens_options must be a JSON object')
                else:
                    options = dict(parsed)
    elif value not in (None, '') and strict:
        raise ValueError('ens_options must be a JSON object')

    if legacy_xor_byte is not None and str(legacy_xor_byte).strip() != '':
        options.setdefault('xor_byte', str(legacy_xor_byte).strip())
    return options


def ens_options_signature(value: Any, legacy_xor_byte: Any = None) -> str:
    """Stable text form for display/logging."""
    opts = parse_ens_options(value, legacy_xor_byte=legacy_xor_byte, strict=False)
    if not opts:
        return ''
    try:
        return json.dumps(opts, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    except Exception:
        return str(opts)


def _parse_xor_byte(value, default: int = 0xA5) -> int:
    """Parse a byte value from int/decimal/hex-like input."""
    if value in (None, ''):
        return int(default) & 0xFF
    if isinstance(value, int):
        return int(value) & 0xFF
    s = str(value).strip()
    if not s:
        return int(default) & 0xFF
    if re.fullmatch(r'[0-9]+', s):
        try:
            return int(s, 10) & 0xFF
        except Exception:
            return int(default) & 0xFF
    sl = s.lower()
    if sl.startswith('0x'):
        sl = sl[2:]
    sl = re.sub(r'[^0-9a-f]', '', sl)
    if not sl:
        return int(default) & 0xFF
    try:
        return int(sl, 16) & 0xFF
    except Exception:
        return int(default) & 0xFF


def _split_tokens(record: str) -> List[str]:
    s = str(record or '').strip()
    if not s:
        return []
    if '|' in s:
        return [x.strip() for x in s.split('|') if x and x.strip()]
    if ';' in s:
        return [x.strip() for x in s.split(';') if x and x.strip()]
    return [x.strip() for x in s.split(',') if x and x.strip()]


def _extract_ipv6_token(value: str) -> str | None:
    text = str(value or '').strip()
    if not text:
        return None
    candidates = [text]
    candidates.extend(match.group(0) for match in _IPV6_CANDIDATE_RE.finditer(text))
    for candidate in candidates:
        if candidate.count(':') < 2:
            continue
        try:
            return str(ipaddress.IPv6Address(candidate))
        except Exception:
            continue
    return None


def _ipv6_packed(token: str) -> bytes:
    return ipaddress.IPv6Address(str(token).strip()).packed


def _parse_bool(value: Any, default: bool = False) -> bool:
    if value in (None, ''):
        return bool(default)
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    normalized = str(value).strip().lower()
    if normalized in ('1', 'true', 'yes', 'on'):
        return True
    if normalized in ('0', 'false', 'no', 'off'):
        return False
    return bool(default)


def _decode_ipv6_segment(
    record: str,
    decoder: Callable[[bytes], bytes],
    segment: str = '5to8',
) -> List[str]:
    out = []
    seen = set()
    use_last_four = str(segment or '5to8').strip().lower() in ('last4', '13to16')
    for tok in _split_tokens(record):
        ipv6_token = _extract_ipv6_token(tok)
        if not ipv6_token:
            continue
        try:
            packed = _ipv6_packed(ipv6_token)
            src = packed[-4:] if use_last_four else packed[4:8]
            if len(src) != 4:
                continue
            ip = str(ipaddress.IPv4Address(decoder(src)))
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
        except Exception:
            continue
    return sorted(out)


def decode_ens_endpoints(
    record: str,
    decoded_ips: List[str],
    suffix_is_port: Any = True,
    *,
    method: str | None = None,
    ens_options=None,
) -> List[str]:
    """Recover authenticated endpoints or attach a legacy bracketed suffix port."""
    if canonical_ens_method(str(method or '').strip()) in (WATCH_METHOD, RECORD_METHOD):
        return []  # Four address bytes contain no port.
    if str(method or '').strip() == 'sha256_hmac_xor':
        options = parse_ens_options(ens_options, strict=False)
        endpoint = _decode_sha256_hmac_xor_endpoint(
            record, key_hex=options.get('key_hex'), marker=options.get('marker', '1488:'),
        )
        # Never promote an unauthenticated outer suffix, even on decode failure.
        return [endpoint] if endpoint and endpoint.rsplit(':', 1)[0] in (decoded_ips or []) else []
    if not _parse_bool(suffix_is_port, default=True):
        return []
    match = _COMMON_PORT_RE.search(str(record or ''))
    if not match:
        return []
    port = int(match.group(1))
    if not 1 <= port <= 65535:
        return []
    endpoints = set()
    for value in decoded_ips or []:
        try:
            ip = str(ipaddress.IPv4Address(str(value).strip()))
        except Exception:
            continue
        endpoints.add(f'{ip}:{port}')
    return sorted(endpoints)


def _ror8(value: int, shift: int) -> int:
    shift = int(shift) % 8
    if shift == 0:
        return int(value) & 0xFF
    return ((int(value) >> shift) | (int(value) << (8 - shift))) & 0xFF


def _nibble_swap(value: int) -> int:
    v = int(value) & 0xFF
    return ((v >> 4) | ((v & 0x0F) << 4)) & 0xFF


def _parse_u32(value: Any, default: int = 0x00400454) -> int:
    if value in (None, ''):
        return int(default) & 0xFFFFFFFF
    if isinstance(value, int):
        return int(value) & 0xFFFFFFFF
    s = str(value).strip()
    if not s:
        return int(default) & 0xFFFFFFFF
    try:
        return int(s, 0) & 0xFFFFFFFF
    except Exception:
        pass
    sl = s.lower().replace('_', '')
    if sl.startswith('0x'):
        sl = sl[2:]
    sl = re.sub(r'[^0-9a-f]', '', sl)
    if not sl:
        return int(default) & 0xFFFFFFFF
    try:
        return int(sl, 16) & 0xFFFFFFFF
    except Exception:
        return int(default) & 0xFFFFFFFF


@ens_decode_register('none')
def decode_ens_none(record: str, **kwargs) -> List[str]:
    return []


def ens_watch_target(domain, text_key, *, node=None, resolver=None, options=None):
    """Bind the observation to a bounded DNS-wire name and exact text key."""
    if node not in (None, '') or resolver not in (None, '') or strict_decoder_options(options):
        raise ValueError('ENS IPv4 watch does not accept node, resolver or decoder overrides')
    name = domain.strip().lower() if isinstance(domain, str) and domain.isascii() else ''
    # Keep the escaped history filename bounded and storage delimiters unambiguous.
    if len(name) > 128 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+eth', name):
        raise ValueError('ENS IPv4 watch requires an ASCII .eth name (up to 128 characters)')
    if not isinstance(text_key, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', text_key):
        raise ValueError('ENS IPv4 watch requires a case-sensitive text key (1–64 letters, digits, _, . or -)')
    return {'name': name, 'text_key': text_key}


def watch_target_from_config(domain):
    """Validate a raw source before legacy fallback or coercion."""
    if str(domain.get('type') or '').strip().upper() != 'ENS' or domain.get('ens_xor_byte') not in (None, ''):
        raise ValueError('ENS IPv4 watch requires ENS without an XOR override')
    return ens_watch_target(domain.get('name'), domain.get('ens_text_key'), node=domain.get('ens_node'),
                            resolver=domain.get('ens_resolver'), options=domain.get('ens_options'))


@ens_decode_register(WATCH_METHOD)
def decode_watch_ipv4(record: str, *, domain, text_key, ens_options=None) -> List[str]:
    """Apply the standard A-record XOR32 transform; this does not authenticate the record."""
    ens_watch_target(domain, text_key, options=ens_options)
    if not isinstance(record, str) or not re.fullmatch(r'0x[0-9a-fA-F]{8}', record):
        return []
    encoded = ipaddress.IPv4Address(int(record, 16))
    decoded, = decode_a_xor32_ipv4([str(encoded)])
    address = ipaddress.IPv4Address(decoded)
    return [str(address)] if address.is_global and not address.is_multicast else []


@ens_decode_register('ipv4_literals')
def decode_ens_ipv4_literals(record: str, **kwargs) -> List[str]:
    """Extract valid plain IPv4 literals from an ENS text record."""
    out = set()
    for match in _IPV4_CANDIDATE_RE.finditer(str(record or '')):
        try:
            out.add(str(ipaddress.IPv4Address(match.group(0))))
        except Exception:
            continue
    return sorted(out)


@ens_decode_register('ipv6_5to8_xor')
def decode_ens_ipv6_5to8_xor(record: str, xor_byte=None, **kwargs) -> List[str]:
    """Decode by taking IPv6 bytes 5~8 (1-indexed), XOR each byte, map to IPv4.

    Example:
      - input token: any IPv6 literal
      - source bytes: packed[4:8]
      - output bytes: source ^ xor_byte (default 0xA5)
    """
    xb = _parse_xor_byte(xor_byte, default=0xA5)
    return _decode_ipv6_segment(
        record,
        lambda src: bytes([(b ^ xb) & 0xFF for b in src]),
    )


def _decode_sha256_hmac_xor_endpoint(record: str, key_hex=None, marker='1488:') -> str | None:
    """Authenticate a bounded ENS record before recovering a literal IPv4:port.

    The key is raw malware configuration bytes, not a precomputed digest.
    Missing/malformed options and unauthenticated records fail closed.
    """
    if not isinstance(record, str) or len(record) > 4096:
        return None
    if not isinstance(marker, str) or not 1 <= len(marker) <= 64:
        return None
    if not isinstance(key_hex, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,256}', key_hex):
        return None
    index = record.find(marker)
    if index < 0:
        return None
    token = re.split(r'[ \t\r\n"]', record[index + len(marker):].strip(), maxsplit=1)[0]
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}){17,}', token):
        return None
    raw = bytes.fromhex(token)
    nonce, ciphertext, tag = raw[:8], raw[8:-8], raw[-8:]
    key = hashlib.sha256(bytes.fromhex(key_hex)).digest()
    expected_tag = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()[:8]
    if not hmac.compare_digest(tag, expected_tag):
        return None
    plaintext = bytearray()
    for offset in range(0, len(ciphertext), 32):
        counter = (offset // 32).to_bytes(4, 'big')
        block = hashlib.sha256(key + nonce + counter).digest()
        plaintext.extend(a ^ b for a, b in zip(ciphertext[offset:offset + 32], block))
    try:
        endpoint = plaintext.decode('ascii')
        host, separator, port = endpoint.rpartition(':')
        if not separator or not re.fullmatch(r'[0-9]{1,5}', port) or not 1 <= int(port) <= 65535:
            return None
        ipaddress.IPv4Address(host)
    except (UnicodeDecodeError, ValueError):
        return None
    # Preserve the authenticated spelling, including any leading port zeroes.
    return endpoint


@ens_decode_register('sha256_hmac_xor')
def decode_ens_sha256_hmac_xor(record: str, key_hex=None, marker='1488:', **kwargs) -> List[str]:
    """Recover an IPv4 from nonce || XOR ciphertext || truncated HMAC-SHA256."""
    endpoint = _decode_sha256_hmac_xor_endpoint(record, key_hex=key_hex, marker=marker)
    return [endpoint.rsplit(':', 1)[0]] if endpoint else []


@ens_decode_register('ROL3210_decode')
def decode_ens_ROL3210_decode(record: str, key_u32=None, segment='5to8', **kwargs) -> List[str]:
    """Decode `2001:db8:XXYY:ZZWW::1` bytes via nibble-swap+rotate+key transform."""

    key = _parse_u32(key_u32, default=0x00400454)

    def _decode_byte(encoded: int, index: int) -> int:
        v = _ror8(_nibble_swap(encoded), index + 1)
        k = (key >> (24 - (index * 8))) & 0xFF
        return ((v ^ k) + k) & 0xFF

    def _decode(src: bytes) -> bytes:
        return bytes([_decode_byte(src[i], i) for i in range(4)])

    return _decode_ipv6_segment(record, _decode, segment=segment)


@ens_decode_register('betavpn_network_full')
def decode_ens_betavpn_network_full(record: str, **kwargs) -> List[str]:
    """Compatibility alias for the betavpn network full cluster name."""
    return decode_ens_ROL3210_decode(record, **kwargs)


def record_options(domain):
    """Validate the original fields before legacy aliases/defaults can change them."""
    if str(domain.get('type')).upper() != 'ENS' or 'ens_xor_byte' in domain:
        raise ValueError('This record requires ENS without a legacy XOR override')
    if domain.get('ens_node', '') != '' or domain.get('ens_resolver', '') != '':
        raise ValueError('This record does not accept node or resolver overrides')
    ens_watch_target(domain.get('name'), domain.get('ens_text_key'), node=domain.get('ens_node'),
                     resolver=domain.get('ens_resolver'))
    options = strict_decoder_options(domain.get('ens_options'))
    record_evidence.record_key(options)
    return options


@ens_decode_register(RECORD_METHOD)
def decode_record_candidates(record: str, *, ens_options=None, domain=None, text_key=None) -> List[str]:
    return record_evidence.interpret(record, strict_decoder_options(ens_options))[1]


@ens_decode_register('ipv6_last4_xor32')
def decode_ens_ipv6_last4_xor32(
    record: str,
    key_u32=None,
    plain_ipv4=False,
    **kwargs,
) -> List[str]:
    """XOR the final four IPv6 bytes with a configurable 32-bit key."""
    key = _parse_u32(key_u32, default=0x00000000).to_bytes(4, 'big')
    decoded = _decode_ipv6_segment(
        record,
        lambda src: bytes(a ^ b for a, b in zip(src, key)),
        segment='last4',
    )
    if _parse_bool(plain_ipv4, default=False):
        decoded = sorted(set(decoded) | set(decode_ens_ipv4_literals(record)))
    return decoded


@ens_decode_register('legacy_doc_sample')
def decode_ens_legacy_doc_sample(record: str, **kwargs) -> List[str]:
    """Legacy parser kept for compatibility with older sample format.

    Expected token format:
      2001:db8:LLLL:RRRR::1
    Output:
      each byte of LLLLRRRR XOR 0xA5 -> IPv4 octets
    """
    out = []
    seen = set()
    prefix = '2001:db8:'
    suffix = '::1'
    for tok in _split_tokens(record):
        t = str(tok).strip().lower()
        if not t.startswith(prefix) or not t.endswith(suffix):
            continue
        body = t[len(prefix): -len(suffix)]
        parts = body.split(':')
        if len(parts) != 2:
            continue
        left, right = parts
        if len(left) != 4 or len(right) != 4:
            continue
        try:
            octets = [
                str(int(left[0:2], 16) ^ 0xA5),
                str(int(left[2:4], 16) ^ 0xA5),
                str(int(right[0:2], 16) ^ 0xA5),
                str(int(right[2:4], 16) ^ 0xA5),
            ]
            ip = '.'.join(octets)
            ipaddress.IPv4Address(ip)
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
        except Exception:
            continue
    return sorted(out)


def decode_ens_hidden_ips(record: str, method: str = 'ipv6_5to8_xor', ens_options=None, **kwargs) -> List[str]:
    selected = canonical_ens_method(str(method or '').strip() or 'ipv6_5to8_xor')
    fn = ENS_DECODE_METHODS.get(selected)
    if not fn:
        return []
    if selected in (WATCH_METHOD, RECORD_METHOD):
        # Only the caller can supply a source; decoder options are not context.
        try:
            return fn(record, ens_options=ens_options, **kwargs)
        except (TypeError, ValueError):
            return []
    merged_kwargs: Dict[str, Any] = {}
    try:
        merged_kwargs.update(parse_ens_options(ens_options, strict=False))
    except Exception:
        pass
    # keep backward compatibility: explicit kwargs override options.
    for k, v in (kwargs or {}).items():
        if v is None:
            continue
        if isinstance(v, str) and not v.strip():
            continue
        merged_kwargs[k] = v
    try:
        return fn(record, **merged_kwargs)
    except TypeError:
        try:
            return fn(record)
        except Exception:
            return []
    except Exception:
        return []
