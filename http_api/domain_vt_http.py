"""Thin authenticated VT batch adapter; jobs own admitted work and deadlines."""
import json
import re
from urllib.parse import urlsplit

from .request_limits import get_request_body

MAX_BODY_BYTES = 128 * 1024
JOB_PATH = re.compile(r'/domain-precheck/vt-jobs/([a-f0-9]{32})(/cancel)?')


def lookup_ip(ip, *, deadline, diagnostics):
    # Preserve the facade's call-time provider seam and live configured key.
    from http_api_handlers import get_ip_report
    if get_ip_report is None:
        diagnostics['error_code'] = 'disabled'
        return None
    return get_ip_report(ip, deadline=deadline, diagnostics=diagnostics)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate field')
        result[key] = value
    return result


def handle_domain_vt(handler):
    from .domain_vt_jobs import VTJobError

    parsed = urlsplit(handler.path)
    service = getattr(handler, 'domain_vt_jobs', None)
    if parsed.query:
        return handler._send_json({'error': 'invalid_request'}, 400)
    if service is None:
        return handler._send_json({'error': 'unavailable'}, 503)
    principal = getattr(handler, 'principal', None)
    body = None
    if handler.command == 'POST':
        if hasattr(handler, '_domain_vt_body'):
            raw = handler._domain_vt_body
        else:
            raw, rejected = get_request_body(handler, max_length=MAX_BODY_BYTES)
            if rejected:
                return
        try:
            body = json.loads(raw, object_pairs_hook=_unique_object) if raw else {}
        except (ValueError, UnicodeError, RecursionError):
            return handler._send_json({'error': 'invalid_request'}, 400)
    try:
        if parsed.path == '/domain-precheck/vt-jobs' and handler.command == 'POST':
            return handler._send_json(service.create(body, principal), 202)
        match = JOB_PATH.fullmatch(parsed.path)
        if match and not match[2] and handler.command == 'GET':
            return handler._send_json(service.get(match[1], principal))
        if match and match[2] and handler.command == 'POST':
            if type(body) is not dict or body:
                return handler._send_json({'error': 'invalid_request'}, 400)
            return handler._send_json(service.cancel(match[1], principal))
    except VTJobError as error:
        return handler._send_json({'error': error.code}, error.status)
    return handler._send_json({'error': 'not_found'}, 404)
