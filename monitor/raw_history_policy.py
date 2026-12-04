"""Bounded consent to keep exact JSON. Never redact and call the result an original."""
import json
import math
import os
import time

from security.redaction import SECRET_KEYS
from .raw_history_files import MAX_BODY

SECRET_FIELDS = SECRET_KEYS | {'misp_url', 'password', 'token', 'access_token', 'client_secret'}


def check_time(deadline):
    if time.monotonic() >= deadline:
        raise ValueError('retry time budget')


def secret_view(config, selected, deadline, ini_path):
    if not isinstance(selected, dict) or ('alerts' in config and type(config['alerts']) is not dict):
        raise ValueError('unknown effective alert configuration')
    if 'alerts' not in config and not selected:
        # Selection returns {} both for an absent file and a read/parse error.
        # Only actual absence is a known unconfigured installation.
        try:
            os.stat(ini_path, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError('unknown effective alert configuration')
    secrets = set()
    visits = total = config_chars = 0

    def walk(value, sensitive=False, depth=0, root=False):
        nonlocal visits, total, config_chars
        visits += 1
        check_time(deadline)
        if type(value) is str:
            config_chars += len(value)
        if visits > 16384 or depth > 32 or config_chars > MAX_BODY:
            raise ValueError('configuration budget')
        if type(value) is dict:
            if len(value) > 16384:
                raise ValueError('configuration budget')
            for k, v in value.items():
                if type(k) is not str or len(k) > 1024:
                    raise ValueError('configuration key')
                if not (root and k.startswith('_')):
                    config_chars += len(k)
                    walk(v, sensitive or k in SECRET_FIELDS, depth+1)
        elif type(value) in (list, tuple):
            if len(value) > 16384:
                raise ValueError('configuration budget')
            for v in value:
                walk(v, sensitive, depth+1)
        elif type(value) is str and sensitive and value:
            if len(value) > 65536:
                raise ValueError('credential budget')
            for text in (value, value.strip()):
                if text and text not in secrets:
                    total += len(text.encode())
                    if total > 65536 or len(secrets) >= 256:
                        raise ValueError('credential budget')
                    secrets.add(text)
        elif type(value) not in (str, int, float, bool, type(None)):
            raise ValueError('unknown configuration')

    walk(config, root=True)
    walk(selected)
    return tuple(secrets)


def admit(name, doc, secrets, deadline):
    if (type(name) is not str or not name or len(name) > 255 or '\x00' in name
            or type(doc) is not dict or doc.keys() != {'meta', 'events', 'current'}
            or type(doc['meta']) is not dict or type(doc['current']) is not dict or type(doc['events']) is not list):
        raise ValueError('unsupported history')
    visits = chars = 0

    def walk(v, depth=0):
        nonlocal visits, chars
        visits += 1
        check_time(deadline)
        if visits > 32768 or depth > 32:
            raise ValueError('history budget')
        if type(v) is dict:
            if len(v) > 16384:
                raise ValueError('history budget')
            for k, child in v.items():
                if type(k) is not str:
                    raise ValueError('history key')
                walk(k, depth+1)
                walk(child, depth+1)
        elif type(v) is list:
            if len(v) > 32768:
                raise ValueError('history budget')
            for child in v:
                walk(child, depth+1)
        elif type(v) is str:
            chars += len(v)
            if chars > MAX_BODY or len(v) > MAX_BODY or any(s in v for s in secrets):
                raise ValueError('history not eligible')
        elif type(v) is int and v.bit_length() <= 128 or type(v) in (bool, type(None)):
            pass
        elif type(v) is not float or not math.isfinite(v):
            raise ValueError('unsupported history value')

    walk(name)
    walk(doc)
    check_time(deadline)


def admit_body(body, secrets, deadline):
    """Check the original UTF-8 bytes in addition to admit()'s decoded strings.

    Use the bounded credentials from secret_view(). Never re-encode the JSON:
    numeric literals, escapes and punctuation between fields are retained too.
    """
    if type(body) is not bytes or not 0 < len(body) <= MAX_BODY:
        raise ValueError('body capacity')
    for secret in secrets:
        check_time(deadline)
        if secret.encode('utf-8') in body:
            raise ValueError('history not eligible')
    check_time(deadline)


def body_bytes(doc, deadline):
    result = bytearray()
    for part in json.JSONEncoder(ensure_ascii=False, indent=2, allow_nan=False).iterencode(doc):
        check_time(deadline)
        piece = part.encode('utf-8')
        if len(result) + len(piece) > MAX_BODY:
            raise ValueError('body capacity')
        result.extend(piece)
    return bytes(result)
