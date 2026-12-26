"""Closed admission for new decoder configuration, never a raw-data migration.

Runtime decoders/readers remain tolerant for historical evidence. New/changed
mutations and previews are closed; unchanged saved definitions have an explicit
compatibility path. Neither path rewrites caller-owned objects.
"""
import ipaddress
import re

from ens_decoder import WATCH_METHOD, canonical_ens_method, strict_decoder_options, watch_target_from_config
from ens_decoder import record_options
from tracedns.ens_record_evidence import METHOD as RECORD_METHOD


_BUILTIN_FIELDS = {
    'none': set(),
    'ipv4_literals': set(),
    'legacy_doc_sample': set(),
    'ipv6_5to8_xor': {'xor_byte'},
    'ROL3210_decode': {'key_u32', 'segment'},
    'betavpn_network_full': {'key_u32', 'segment'},
    'ipv6_last4_xor32': {'key_u32', 'plain_ipv4'},
    'sha256_hmac_xor': {'key_hex', 'marker'},
}
_STEP_FIELDS = {
    'regex': {'op', 'pattern', 'group'},
    'base64': {'op'},
    'urlsafe_b64': {'op'},
    'xor_hex': {'op', 'key'},
    'xor32_ipv4': {'op', 'key', 'key_hex'},
    'extract_ip_prefix': {'op'},
    'ascii': {'op'},
}


def _number(value, mode):
    """Admit only complete known spellings; preserve each consumer's radix.

    In particular ENS u32 zero-padded strings fall back to hex, whereas the
    legacy A xor32 decoder treats digit-only strings as decimal. No masking,
    lossy punctuation stripping or fallback-to-default is validation.
    """
    maximum = 255 if mode == 'byte' else 4294967295
    if type(value) is int:
        number = value
    elif type(value) is str and value.strip():
        text = value.strip()
        if mode == 'a32' and '.' in text:
            number = int(ipaddress.IPv4Address(text))
        elif mode in ('byte', 'a32') and re.fullmatch(r'[0-9]+', text):
            number = int(text, 10)
        else:
            number = None
            if mode == 'u32' and re.fullmatch(
                    r'\+?(?:[0-9](?:_?[0-9])*|0[xX][0-9a-fA-F](?:_?[0-9a-fA-F])*|'
                    r'0[bB][01](?:_?[01])*|0[oO][0-7](?:_?[0-7])*)', text):
                try:
                    number = int(text, 0)
                except ValueError:
                    pass  # Retain the ENS zero-padded hex convention below.
            if number is None:
                if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+(?:[ _:\-]+[0-9a-fA-F]+)*', text):
                    raise ValueError('invalid decoder numeric key')
                digits = re.sub(r'[ _:\-]', '', text.removeprefix('0x').removeprefix('0X'))
                if mode == 'a32' and len(digits) != 8:
                    raise ValueError('xor32_ipv4 hex key must contain four bytes')
                number = int(digits, 16)
    else:
        raise ValueError('decoder numeric key must be an integer or string')
    if not 0 <= number <= maximum:
        raise ValueError('decoder numeric key out of range')


def _boolean(value):
    if type(value) is bool or (type(value) is int and value in (0, 1)):
        return
    if type(value) is str and value.strip().lower() in (
            '1', 'true', 'yes', 'on', '0', 'false', 'no', 'off'):
        return
    raise ValueError('invalid decoder boolean')


def validate_domain_decoder_options(domain):
    """Return detached active options, retaining native defaults and aliases."""
    kind = str(domain.get('type') or '').strip().upper()
    if kind not in ('ENS', 'SNS'):
        return {}
    prefix = kind.lower()
    default = 'ipv6_5to8_xor' if kind == 'ENS' else 'ROL3210_decode'
    method = domain.get(f'{prefix}_decode', default)
    if method is None:
        method = default
    if type(method) is not str:
        raise ValueError(f'invalid {prefix}_decode')
    method = method.strip() or default
    if method == RECORD_METHOD or (kind == 'SNS' and str(domain.get('ens_decode')).strip() == RECORD_METHOD):
        return record_options(domain)
    if canonical_ens_method(method) == WATCH_METHOD:
        watch_target_from_config(domain)
        return {}
    fields = _BUILTIN_FIELDS.get(method)
    if fields is None:
        raise ValueError(f'unknown {prefix}_decode')
    if kind == 'ENS' and method != 'sha256_hmac_xor':
        fields = fields | {'suffix_is_port'}
    options = strict_decoder_options(domain.get(f'{prefix}_options'))
    if kind == 'ENS':
        legacy = domain.get('ens_xor_byte')
        if legacy is not None and not (type(legacy) is str and not legacy.strip()):
            _number(legacy, 'byte')
            options.setdefault('xor_byte', str(legacy).strip())
    if options.keys() - fields:
        raise ValueError(f'unknown {prefix}_options field for decoder')
    for key, value in options.items():
        if key in ('xor_byte', 'key_u32'):
            _number(value, 'byte' if key == 'xor_byte' else 'u32')
        elif key in ('plain_ipv4', 'suffix_is_port'):
            _boolean(value)
        elif key == 'segment':
            if type(value) is not str or value.strip().lower() not in ('5to8', 'last4', '13to16'):
                raise ValueError('invalid decoder segment')
        elif key == 'marker':
            if type(value) is not str or not 1 <= len(value) <= 64:
                raise ValueError('decoder marker must contain 1..64 characters')
    if method == 'sha256_hmac_xor':
        key = options.get('key_hex')
        if type(key) is not str or re.fullmatch(r'(?:[0-9a-fA-F]{2}){1,256}', key) is None:
            raise ValueError('key_hex must contain 1..256 hex bytes')
    return options


def same_decoder_value(left, right):
    """JSON-shaped equality without Python's True == 1 compatibility hole."""
    if type(left) is not type(right):
        return False
    try:
        if isinstance(left, dict):
            return left.keys() == right.keys() and all(
                same_decoder_value(value, right[key]) for key, value in left.items())
        if isinstance(left, list):
            return len(left) == len(right) and all(
                same_decoder_value(a, b) for a, b in zip(left, right))
        return left == right
    except RecursionError:
        return False


def prepare_domain_decoders(domains, previous=()):
    """Admit mutations, grandfather only the same target/method/raw options.

    A full-form UI save is not an instruction to migrate historical options.
    Preserve their exact representation; never let normalizing a no-op erase
    a legacy alias, opaque field or JSON-text value. Newly changed options
    still pass the closed validator even when another target carries them.
    """
    from copy import deepcopy
    from config_manager import domain_identity, normalize_domains

    def items(value):
        return value if isinstance(value, list) else [value]

    def identities(value):
        # Use the real normalizer's skips and identity fields, not raw identity:
        # e.g. blank names disappear and a falsy ENS node may become text.
        return [domain_identity(d) for d in normalize_domains([value])]

    prior = {}
    for old in items(previous):
        for identity in identities(old):
            prior.setdefault(identity, []).append(old)
    owned = deepcopy(domains)
    preserved = {}
    seen = set()
    for domain in items(owned):
        normalized_ids = identities(domain)
        identity = normalized_ids[0] if normalized_ids else None
        first = identity is not None and identity not in seen
        seen.update(normalized_ids)
        if not isinstance(domain, dict):
            continue
        kind = str(domain.get('type') or '').strip().upper()
        if kind not in ('ENS', 'SNS'):
            continue
        prefix = kind.lower()
        fields = (('ens_options', 'ens_xor_byte') if kind == 'ENS'
                  else ('sns_options', 'ens_options', 'ens_decode'))
        # Only the first retained old entry can authorize an effective target.
        # Unchanged discarded occurrences may remain discarded, never promoted.
        old_entries = prior.get(identity, [])
        if first:
            old_entries = old_entries[:1]
        default = 'ipv6_5to8_xor' if kind == 'ENS' else 'ROL3210_decode'

        def method(value):
            selected = value.get(f'{prefix}_decode')
            if kind == 'SNS' and (selected is None or selected == ''):
                selected = value.get('ens_decode')
            if selected is None:
                return default
            return (selected.strip() or default) if type(selected) is str else selected

        values = {key: domain[key] for key in fields if key in domain}
        # Always check the raw source, including for a saved method alias.
        # Normalized identities discard details such as trailing dots.
        selected = method(domain)
        if canonical_ens_method(selected) not in (WATCH_METHOD, RECORD_METHOD) and any(
                isinstance(old, dict) and same_decoder_value(method(old), selected)
                and same_decoder_value({key: old[key] for key in fields if key in old}, values)
                for old in old_entries):
            if first:
                preserved[identity] = values
        else:
            # Old SNS runtime fallback aliases are retained only unchanged;
            # changed/new mutation input must explicitly use canonical fields.
            if kind == 'SNS' and any(domain.get(key) for key in ('ens_options', 'ens_decode')):
                raise ValueError('changed SNS targets must use sns_decode and sns_options')
            options = validate_domain_decoder_options(domain)
            if kind == 'ENS' and options:
                domain['ens_options'] = options
    normalized = normalize_domains(owned)
    for domain in normalized:
        values = preserved.get(domain_identity(domain))
        if values is not None:
            # normalize_domains may otherwise merge/drop an unchanged alias.
            if domain.get('type') == 'ENS':
                domain.pop('ens_options', None)
                domain.pop('ens_xor_byte', None)
            else:
                domain.pop('sns_options', None)
            domain.update(deepcopy(values))
    return normalized


def validate_legacy_steps(steps, decoder_type):
    """Historical bounded startup/no-op policy, NOT fresh admission.

    Preserve pre-R43 opaque fields and factory interpretation only for saved
    definitions or unchanged name/kind/steps. Keep all former admission bounds
    and the real factory's operation/required-field validation.
    """
    if not isinstance(steps, list) or not 1 <= len(steps) <= 12:
        return False, 'steps must be a non-empty list with <=12 steps'
    total_chars = 0
    for step in steps:
        if not isinstance(step, dict) or 'op' not in step:
            return False, 'each step must be a dict with op field'
        try:
            total_chars += sum(len(str(v)) for v in step.values())
        except (ValueError, RecursionError):
            return False, 'steps too large'
        if total_chars > 2000:
            return False, 'steps too large'
        if step.get('op') == 'regex':
            pattern = step.get('pattern', '')
            if not isinstance(pattern, str) or len(pattern) > 300:
                return False, 'regex pattern too long'
            try:
                import regex_safety
                regex_safety.compile_safe_regex(pattern, name='/decoders/custom')
            except (ValueError, OverflowError):
                return False, 'invalid or unsafe regex'
        if step.get('op') == 'xor_hex':
            key = step.get('key', '')
            if not isinstance(key, str) or len(key) > 128:
                return False, 'xor_hex key too long'
        if step.get('op') == 'xor32_ipv4':
            key = step.get('key', step.get('key_hex', ''))
            if key is not None and len(str(key)) > 64:
                return False, 'xor32_ipv4 key too long'
    return True, ''


def validate_steps(steps, decoder_type):
    if decoder_type not in ('TXT', 'A'):
        return False, 'decoder_type must be TXT or A'
    if type(steps) is not list or not 1 <= len(steps) <= 12:
        return False, 'steps must be a non-empty list with <=12 steps'
    total_chars = 0
    for step in steps:
        if type(step) is not dict or type(step.get('op')) is not str:
            return False, 'each step must be a dict with op field'
        op = step['op']
        fields = _STEP_FIELDS.get(op)
        if fields is None or (op == 'xor32_ipv4' and decoder_type != 'A'):
            return False, 'invalid decoder operation'
        if step.keys() - fields:
            return False, 'unknown decoder step field'
        # Bound/scalar-check before repr, regex compilation or numeric parsing.
        if any(type(v) not in (str, int) for v in step.values()):
            return False, 'invalid decoder step field type'
        try:
            total_chars += sum(len(str(v)) for v in step.values())
        except ValueError:
            return False, 'steps too large'
        if total_chars > 2000:
            return False, 'steps too large'
        if op == 'regex':
            pat = step.get('pattern')
            if type(pat) is not str or len(pat) > 300:
                return False, 'regex pattern required with <=300 characters'
            try:
                import regex_safety
                compiled = regex_safety.compile_safe_regex(pat, name='/decoders/custom')
            except (ValueError, OverflowError):
                return False, 'invalid or unsafe regex'
            group = step.get('group', 1)
            if not ((type(group) is int and 0 <= group <= compiled.groups)
                    or (type(group) is str and group in compiled.groupindex)):
                return False, 'regex group must identify an existing capture'
        if op == 'xor_hex':
            key = step.get('key')
            if type(key) is not str or len(key) > 128:
                return False, 'xor_hex key required with <=128 characters'
            try:
                if not bytes.fromhex(key):
                    return False, 'xor_hex key must contain hex bytes'
            except ValueError:
                return False, 'xor_hex key must contain hex bytes'
        if op == 'xor32_ipv4':
            # Both spellings are historical; validate even a shadowed alias.
            # The factory's existing key-before-key_hex precedence is retained.
            for field in ('key', 'key_hex'):
                if field in step:
                    key = step[field]
                    if len(str(key)) > 64:
                        return False, 'xor32_ipv4 key too long'
                    try:
                        _number(key, 'a32')
                    except ValueError:
                        return False, 'invalid xor32_ipv4 key'
    return True, ''
