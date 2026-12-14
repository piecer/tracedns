"""Evidence checks for the report-specific ENS watch. Never perform I/O here."""
import hashlib
import re
from copy import deepcopy

from config_manager import domain_storage_name
from ens_decoder import WATCH_METHOD, decode_watch_ipv4, ens_watch_target, watch_target_from_config
from .diagnostics import QUERY_REASONS


def watch_provider_id(provider):
    """An opaque match key; historical URLs can outlive config redaction."""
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
    watch = definition.ens_decode == WATCH_METHOD
    if watch:
        try:
            watch_target_from_config(vars(definition))
        except ValueError:
            # A malformed saved definition can share a storage key with an
            # earlier valid watch. It cannot authorize even a cached answer.
            provider = None
    meta = history.get('meta', {})
    changed = False
    if not watch or not provider or meta.get('ens_watch_source') != watch_provider_id(provider):
        for key in ('ens_watch_attempt', 'ens_watch_source'):
            if key in meta:
                del meta[key]
                changed = True
    for server, item in list(current.items()):
        is_watch = item.get('ens_decode') == WATCH_METHOD
        if watch != is_watch or (watch and (server != provider or not valid_watch_evidence(name, item))):
            del current[server]
            changed = True
    if watch and provider and provider not in current:
        saved = history.get('current', {}).get(provider)
        if saved and saved.get('ens_decode') == WATCH_METHOD and valid_watch_evidence(name, saved):
            current[provider] = deepcopy(saved)
            changed = True
    return changed


def valid_watch_evidence(target, item, *, event_type=None):
    """Do not trust a stored role, port list or candidate independently of its source.

    History event sides inherit their type from the enclosing event. Other
    decoders may have been used for this same name before the watch was enabled.
    """
    if item.get('ens_decode') != WATCH_METHOD and 'ens_watch' not in item:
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
