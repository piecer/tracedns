"""Evidence checks for ENS IPv4 observations. Never perform I/O here."""
import hashlib
import json
import re
from copy import deepcopy

from config_manager import domain_storage_name
from ens_decoder import WATCH_METHOD, canonical_ens_method, decode_watch_ipv4, ens_watch_target, watch_target_from_config
from ens_decoder import record_options
from tracedns import ens_record_evidence as evidence
from .diagnostics import QUERY_REASONS


def watch_provider_id(provider, definition=None):
    """An opaque match key; historical URLs can outlive config redaction."""
    if definition and definition.ens_decode == evidence.METHOD:
        provider = json.dumps([provider, evidence.METHOD, definition.ens_options], sort_keys=True)
    return 'ens-' + hashlib.sha256(provider.encode('utf-8')).hexdigest()


def valid_watch_attempt(meta):
    """Accept only the same closed diagnostics emitted by the monitor."""
    attempt = meta.get('ens_watch_attempt')
    source = meta.get('ens_watch_source')
    if (type(attempt) is not dict or attempt.keys() != {'status', 'observed_at', 'reason'}
            or type(source) is not str or not re.fullmatch(r'ens-[0-9a-f]{64}', source)
            or type(attempt['observed_at']) is not int or not 0 <= attempt['observed_at'] < 2**53):
        return False
    reason = attempt['reason']
    return ((attempt['status'] == 'ok' and reason is None)
            or (attempt['status'] == 'error' and type(reason) is str and reason in QUERY_REASONS))


def scope_watch_sources(name, definition, provider, current, history):
    """Keep inactive evidence in history but out of all live read models.

    Called under the repository's configuration and state fences, including
    the first configuration after restart. Keep the leased mappings intact.
    """
    method = canonical_ens_method(definition.ens_decode)
    watch = method in (WATCH_METHOD, evidence.METHOD)
    if watch:
        try:
            if method == evidence.METHOD:
                record_options(definition.config_fields())
            else:
                watch_target_from_config(vars(definition))
        except ValueError:
            # A malformed saved definition can share a storage key with an
            # earlier valid watch. It cannot authorize even a cached answer.
            provider = None
    meta = history.get('meta', {})
    changed = False
    if not watch or not provider or meta.get('ens_watch_source') != watch_provider_id(provider, definition):
        for key in ('ens_watch_attempt', 'ens_watch_source'):
            if key in meta:
                del meta[key]
                changed = True

    def matches(item):
        return (item.get('ens_decode') == method and valid_watch_evidence(name, item)
                and (method != evidence.METHOD or item.get('ens_options') == definition.ens_options))

    for server, item in list(current.items()):
        is_watch = item.get('ens_decode') in (WATCH_METHOD, evidence.METHOD)
        if watch != is_watch or (watch and (server != provider or not matches(item))):
            del current[server]
            changed = True
    if watch and provider and provider not in current:
        saved = history.get('current', {}).get(provider)
        if saved and matches(saved):
            current[provider] = deepcopy(saved)
            changed = True
    return changed


# Only for reading v1 history. These checksums cover each entire retired
# [lowercase name, exact key, metadata] tuple, not lookup defaults. This
# keeps swapped or edited annotations invalid without shipping a target list.
_V1_EVIDENCE = frozenset({
    'aecfd640fe6dceafeefb82e93c58de3ace3a5289486032c4cd9272c06b3583bf',
    '540a70b5dc9ed38f521514f127726983f9e590722994feb7cace0871c9a81b89',
})


def normalize_loaded_watch(target, item):
    """Translate only a validated v1 snapshot in the freshly parsed history.

    The next scan must compare like with like, not report a metadata-only
    change. The caller still validates the raw value, decoded IP and target.
    """
    method = item.get('ens_decode')
    if method == WATCH_METHOD or canonical_ens_method(method) != WATCH_METHOD:
        return
    name = target.partition(' [ENS:')[0]
    key = item.get('ens_text_key')
    source = ens_watch_target(name, key)
    data = json.dumps([source['name'], key, item.get('ens_watch')], sort_keys=True, separators=(',', ':'))
    if hashlib.sha256(data.encode()).hexdigest() not in _V1_EVIDENCE:
        raise ValueError('inconsistent legacy ENS evidence')
    item.update(ens_decode=WATCH_METHOD, ens_watch=source)


def valid_watch_evidence(target, item, *, event_type=None):
    """Recompute the source and decoded address before accepting an observation.

    History event sides inherit their type from the enclosing event. Other
    decoders may have been used for this same name before the watch was enabled.
    """
    if item.get('ens_decode') == evidence.METHOD or 'record_state' in item:
        values = item.get('values')
        if (item.get('ens_decode') != evidence.METHOD or item.get('type', event_type) != 'ENS'
                or event_type not in (None, 'ENS') or item.get('decoded_endpoints', []) != []
                or type(values) is not list or len(values) != 1 or not isinstance(target, str)
                or type(item.get('ens_options')) is not dict
                or any(k in item for k in ('ens_watch', 'ens_xor_byte', 'ens_node', 'ens_resolver'))):
            return False
        source = dict(item, type='ENS', name=target.partition(' [ENS:')[0])
        try:
            state, ips = evidence.interpret(values[0], record_options(source))
        except ValueError:
            return False
        return (domain_storage_name(source) == target and item.get('record_state') == state
                and item.get('decoded_ips') == ips)
    if canonical_ens_method(item.get('ens_decode')) != WATCH_METHOD and 'ens_watch' not in item:
        return True
    if (item.get('ens_decode') != WATCH_METHOD or item.get('type', event_type) != 'ENS'
            or event_type not in (None, 'ENS') or item.get('decoded_endpoints', []) != []
            or any(k in item for k in ('ens_xor_byte', 'ens_node', 'ens_resolver', 'ens_options'))):
        return False
    values = item.get('values')
    if type(values) is not list or len(values) != 1 or not isinstance(target, str):
        return False
    name = target.partition(' [ENS:')[0]
    key = item.get('ens_text_key')
    try:
        expected = ens_watch_target(name, key)
    except ValueError:
        return False
    if target != domain_storage_name({'type': 'ENS', 'name': name, 'ens_text_key': key}):
        return False
    candidate = decode_watch_ipv4(values[0], domain=name, text_key=key)
    return bool(candidate) and item.get('decoded_ips') == candidate and item.get('ens_watch') == expected
