#!/usr/bin/env python3
"""
Configuration file management utilities.
Provides simple read/write helpers and domain normalization.
"""
import json
import logging
import os
import stat
import tempfile
from copy import deepcopy

from ens_decoder import WATCH_METHOD, canonical_ens_method, watch_target_from_config
from ens_decoder import record_options
from tracedns.ens_record_evidence import METHOD as RECORD_METHOD


def _parse_json_object(value):
    """Best-effort parse for JSON-object style settings fields."""
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return obj
        except Exception:
            return None
    return None


def domain_identity(value):
    """Return a stable identity for one configured domain target.

    A plain domain name remains unique by name for legacy DNS records. ENS
    targets may monitor multiple text records on the same ENS name, so their
    identity also includes the ENS text record key.
    """
    if isinstance(value, dict):
        name = str(value.get('name', '')).strip().rstrip('.').lower()
        typ = str(value.get('type') or 'A').strip().upper() or 'A'
        if typ == 'RPC':
            from rpc_query import PROFILE
            label = str(value.get('name', '')).strip().lower()
            return f"{label}|RPC|{value.get('rpc_profile', PROFILE)}"
        if typ == 'DHT':
            label = str(value.get('name', '')).strip().lower()
            return f"{label}|DHT|{str(value.get('dht_public_key') or '').lower()}"
        if typ in ('ENS', 'SNS'):
            default_key = 'TXT' if typ == 'SNS' else 'ipv6'
            text_key = str(value.get('ens_text_key') or default_key).strip() or default_key
            if typ == 'ENS':
                ens_node = str(value.get('ens_node') or '').strip().lower()
                ens_resolver = str(value.get('ens_resolver') or '').strip().lower()
                return f"{name}|ENS|{text_key}|{ens_node}|{ens_resolver}"
            return f"{name}|SNS|{text_key}"
        return name
    return str(value or '').strip().rstrip('.').lower()


def domain_storage_name(value):
    """Return the runtime/history key used to store one configured target."""
    if isinstance(value, dict):
        name = str(value.get('name', '')).strip().rstrip('.')
        typ = str(value.get('type') or 'A').strip().upper() or 'A'
        if typ == 'RPC':
            from rpc_query import PROFILE
            label = str(value.get('name', '')).strip()
            return f"{label} [RPC:{value.get('rpc_profile', PROFILE)}]"
        if typ == 'DHT':
            label = str(value.get('name', '')).strip()
            return f"{label} [DHT:{str(value.get('dht_public_key') or '').lower()}]"
        if typ in ('ENS', 'SNS'):
            default_key = 'TXT' if typ == 'SNS' else 'ipv6'
            text_key = str(value.get('ens_text_key') or default_key).strip() or default_key
            suffix = f"{typ}:{text_key}"
            if typ == 'ENS':
                ens_node = str(value.get('ens_node') or '').strip()
                if ens_node:
                    suffix += f" node:{ens_node}"
                ens_resolver = str(value.get('ens_resolver') or '').strip()
                if ens_resolver:
                    suffix += f" resolver:{ens_resolver}"
            return f"{name} [{suffix}]"
        return name
    return str(value or '').strip().rstrip('.')


def validate_dht_domain(value):
    """Side-effect-free admission for a DHT label/key and bounded lookup options."""
    from dht_query import validate_dht_config
    from urllib.parse import quote
    label = value.get('name')
    if (type(label) is not str or not label.strip() or len(label) > 253 or
            any(ord(char) < 32 or ord(char) == 127 for char in label)):
        raise ValueError('invalid DHT display label')
    # JSON admission follows the optional-object schema. The Python lookup
    # API's options=None default is distinct from an explicit JSON null.
    if 'dht_options' in value and value['dht_options'] is None:
        raise ValueError('invalid_options')
    validate_dht_config(value.get('dht_public_key'), value.get('dht_options'))
    # The existing reversible history filename must fit one filesystem component.
    if len(quote(domain_storage_name(value), safe='.-_|').encode('ascii')) + 5 > 255:
        raise ValueError('DHT display label is too long for a history filename')


def validate_rpc_domain(value):
    """Admit only the read-only built-in RPC profile; names are display labels."""
    from rpc_query import PROFILE
    from urllib.parse import quote
    label = value.get('name')
    if (type(label) is not str or not label.strip() or len(label) > 253 or
            any(ord(char) < 32 or ord(char) == 127 for char in label)):
        raise ValueError('invalid RPC display label')
    if value.get('rpc_profile', PROFILE) != PROFILE:
        raise ValueError('rpc_invalid_profile')
    if any(key.startswith('rpc_') and key != 'rpc_profile' for key in value):
        raise ValueError('unsupported RPC option')
    if len(quote(domain_storage_name(value), safe='.-_|').encode('ascii')) + 5 > 255:
        raise ValueError('RPC display label is too long for a history filename')


def validate_rpc_domains(values):
    items = values if isinstance(values, list) else [values]
    for item in items:
        if isinstance(item, dict) and str(item.get('type') or '').upper() == 'RPC':
            validate_rpc_domain(item)


def validate_dht_domains(values):
    items = values if isinstance(values, list) else [values]
    for item in items:
        if isinstance(item, dict) and str(item.get('type') or '').upper() == 'DHT':
            validate_dht_domain(item)


def read_config(path):
    """
    Read a JSON config file and return as a dict.
    Returns an empty dict on missing path or read error.

    Args:
        path (str): path to the config file

    Returns:
        dict: parsed config or empty dict
    """
    if not path:
        return {}
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return json.load(f) or {}
    except Exception as e:
        logging.warning("read_config failed (%s): %s", path, e)
        return {}


# Outcome proofs are bounded byte comparisons, not the lossy startup reader.
CONFIG_PROOF_BYTES = 8 * 1024 * 1024


def config_image(cfg):
    image = bytearray()
    for part in json.JSONEncoder(ensure_ascii=False, indent=2).iterencode(cfg):
        encoded = part.encode('utf-8')
        if len(image) + len(encoded) > CONFIG_PROOF_BYTES:
            raise ValueError('config proof unavailable')
        image.extend(encoded)
    return bytes(image)


def read_config_image(path):
    """Exact local file visibility, or absence; unsupported shapes raise.

    NONBLOCK prevents a FIFO open/read from waiting for a peer. Never follow a
    symlink, parse untrusted JSON, log content, or read more than the fixed cap.
    This is not a power-loss or arbitrary cross-process writer guarantee.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > CONFIG_PROOF_BYTES:
            raise ValueError('config proof unavailable')
        image = os.read(fd, before.st_size + 1)
        after = os.fstat(fd)
        current = os.stat(path, follow_symlinks=False)
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (len(image) != before.st_size or identity(before) != identity(after)
                or identity(after) != identity(current)):
            raise ValueError('config proof unavailable')
        return image
    finally:
        os.close(fd)


def write_config(path, cfg):
    """
    Write cfg (a dict) to the specified path as JSON.
    Replaces the destination atomically and propagates failures to the caller.

    Args:
        path (str): destination file path
        cfg (dict): configuration to write
    """
    if not path:
        return
    tmp_path = None
    try:
        directory = os.path.dirname(os.path.abspath(path))
        with tempfile.NamedTemporaryFile(
            'w', encoding='utf-8', dir=directory, prefix='.tracedns-',
            suffix='.tmp', delete=False,
        ) as f:
            tmp_path = f.name
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def normalize_domains(value):
    """
    Normalize domain input into a list of dicts.

    Returns a list like:
      [{ 'name': 'example.com', 'type': 'A',
         'txt_decode': 'cafebabe_xor_base64',
         'a_decode': 'xor32_ipv4', 'a_xor_key': 'E7708E59',
         'ens_text_key': 'ipv6', 'ens_decode': 'ipv6_5to8_xor',
         'ens_options': {'xor_byte': '0xA5'} }, ...]
    Accepts strings, lists, or dicts. If an item is a dict and contains
    `txt_decode` / `a_decode` / `a_xor_key` / `ens_text_key` /
    `ens_decode` / `ens_options` fields are preserved.

    Args:
        value: domain information (string, list, or dict)

    Returns:
        list: normalized domain dictionaries
    """
    if not value:
        return []
    out = []
    seen = set()
    items = value if isinstance(value, list) else [value]
    for it in items:
        if it is None:
            continue
        if isinstance(it, dict):
            name = str(it.get('name', '')).strip()
            typ = str(it.get('type', 'A')).upper() if it.get('type') else 'A'
            txt_decode = it.get('txt_decode')
            a_decode = it.get('a_decode')
            a_xor_key = it.get('a_xor_key')
            ens_text_key = it.get('ens_text_key')
            ens_decode = it.get('ens_decode')
            ens_xor_byte = it.get('ens_xor_byte')
            ens_node = it.get('ens_node')
            ens_resolver = it.get('ens_resolver')
            if typ == 'ENS' and str(ens_decode).strip() == RECORD_METHOD:
                try:
                    ens_options = record_options(it)
                except ValueError:
                    ens_options = {'_invalid_record': True}
            elif typ == 'ENS' and canonical_ens_method(str(ens_decode).strip()) == WATCH_METHOD:
                try:
                    watch_target_from_config(it)
                    ens_options = {}
                except ValueError:
                    # DomainSpec retains only dict options. Keep a rejection
                    # marker through normalization, without breaking other
                    # targets or preventing repair of a malformed saved watch.
                    ens_options = {'_invalid_watch': True}
            else:
                ens_options = _parse_json_object(it.get('ens_options'))
            sns_decode = it.get('sns_decode')
            sns_options = _parse_json_object(it.get('sns_options'))
            if ens_options is None and ens_xor_byte is not None and str(ens_xor_byte).strip() != '':
                ens_options = {'xor_byte': str(ens_xor_byte).strip()}
        else:
            s = str(it)
            # split comma/newline
            parts = [p.strip() for p in s.replace(',', '\n').splitlines() if p.strip()]
            # each part default type A
            for p in parts:
                name = p
                typ = 'A'
                txt_decode = None
                ens_text_key = None
                ens_decode = None
                ens_xor_byte = None
                ens_node = None
                ens_resolver = None
                ens_options = None
                sns_decode = None
                sns_options = None
                item = {'name': name, 'type': typ}
                ident = domain_identity(item)
                if name and ident not in seen:
                    out.append(item)
                    seen.add(ident)
            continue
        if not name:
            continue
        d: dict[str, object] = {'name': name, 'type': typ}
        if typ == 'RPC':
            from rpc_query import PROFILE
            d['rpc_profile'] = it.get('rpc_profile', PROFILE)
        if typ == 'DHT':
            # Preserve invalid values too: admission must reject, not repair them.
            d['dht_public_key'] = it.get('dht_public_key')
            if 'dht_options' in it:
                d['dht_options'] = deepcopy(it['dht_options'])
        if txt_decode:
            d['txt_decode'] = txt_decode
        if a_decode is not None and str(a_decode).strip() != '':
            d['a_decode'] = str(a_decode).strip()
        if a_xor_key is not None and str(a_xor_key).strip() != '':
            d['a_xor_key'] = str(a_xor_key).strip()
        if typ in ('ENS', 'SNS'):
            if ens_text_key is not None and str(ens_text_key).strip() != '':
                d['ens_text_key'] = str(ens_text_key).strip()
            if typ == 'ENS' and ens_node is not None and str(ens_node).strip() != '':
                d['ens_node'] = str(ens_node).strip()
            if typ == 'ENS' and ens_resolver is not None and str(ens_resolver).strip() != '':
                d['ens_resolver'] = str(ens_resolver).strip()
            if typ == 'ENS' and ens_decode is not None and str(ens_decode).strip() != '':
                d['ens_decode'] = str(ens_decode).strip()
            if typ == 'ENS' and isinstance(ens_options, dict) and ens_options:
                d['ens_options'] = ens_options
            elif typ == 'ENS' and ens_xor_byte is not None and str(ens_xor_byte).strip() != '':
                # legacy fallback for old config entries
                d['ens_options'] = {'xor_byte': str(ens_xor_byte).strip()}
            if typ == 'SNS' and str(ens_decode).strip() == RECORD_METHOD:
                d['sns_decode'] = RECORD_METHOD  # keep forbidden alias through saved-file normalization
            elif typ == 'SNS' and sns_decode is not None and str(sns_decode).strip() != '':
                d['sns_decode'] = str(sns_decode).strip()
            elif typ == 'SNS' and canonical_ens_method(str(ens_decode).strip()) == WATCH_METHOD:
                # Preserve the forbidden fallback alias for pre-fetch rejection.
                d['sns_decode'] = WATCH_METHOD
            if typ == 'SNS' and isinstance(sns_options, dict) and sns_options:
                d['sns_options'] = sns_options
        ident = domain_identity(d)
        if ident in seen:
            continue
        out.append(d)
        seen.add(ident)
    return out
