"""Single-attempt VT transport with a cooperative monotonic deadline.

No worker is detached here. Native DNS/connect may outlive the budget; its caller
must retain physical ownership until return. Every raw response receive (including
HTTP headers/chunk framing) rebinds its socket timeout to the remaining budget.
"""
import http.client
import io
import json
import time

MAX_RESPONSE_BYTES = 1024 * 1024


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return min(15.0, seconds)


class _DeadlineReader(io.RawIOBase):
    def __init__(self, raw, sock, deadline):
        self.raw = raw
        self.sock = sock
        self.deadline = deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        self.sock.settimeout(remaining(self.deadline))
        count = self.raw.readinto(buffer)
        remaining(self.deadline)
        return count

    def close(self):
        try:
            self.raw.close()
        finally:
            super().close()


class _ReadSocket:
    """HTTPResponse's makefile adapter; native SocketIO retains socket custody."""
    def __init__(self, sock, deadline):
        self.sock = sock
        self.deadline = deadline

    def makefile(self, mode):
        raw = self.sock.makefile(mode, buffering=0)
        try:
            return io.BufferedReader(_DeadlineReader(raw, self.sock, self.deadline))
        except BaseException:
            raw.close()
            raise


def _connection(deadline):
    # Default HTTPSConnection verifies both certificate and hostname.
    return http.client.HTTPSConnection('www.virustotal.com', timeout=remaining(deadline))


def _report(data):
    attrs = data['data']['attributes']
    stats = attrs['last_analysis_stats']
    return {
        'malicious': int(stats.get('malicious', 0)),
        'suspicious': int(stats.get('suspicious', 0)),
        'harmless': int(stats.get('harmless', 0)),
        'undetected': int(stats['undetected']) if 'undetected' in stats else None,
        'last_analysis_date': attrs.get('last_analysis_date'),
        'as_owner': attrs.get('as_owner'),
        'asn': attrs.get('asn'),
        'country': attrs.get('country'),
        'raw': data,
    }


def fetch(ip, api_key, deadline):
    """Return (legacy-shaped report, fixed error code), with no retries/logging."""
    conn = None
    response = None
    try:
        remaining(deadline)
        conn = _connection(deadline)
        conn.response_class = lambda sock, **kw: http.client.HTTPResponse(_ReadSocket(sock, deadline), **kw)
        conn.connect()
        conn.sock.settimeout(remaining(deadline))
        conn.request('GET', f'/api/v3/ip_addresses/{ip}', headers={
            'x-apikey': api_key, 'Accept-Encoding': 'identity', 'Connection': 'close',
        })
        remaining(deadline)
        response = conn.getresponse()
        remaining(deadline)
        if response.status != 200:
            return None, {401: 'unauthorized', 403: 'unauthorized', 404: 'not_found',
                          429: 'rate_limited'}.get(response.status, 'upstream_error')
        if response.getheader('Content-Encoding', 'identity').lower() != 'identity':
            return None, 'invalid_response'
        length = response.getheader('Content-Length')
        if length is not None and int(length) > MAX_RESPONSE_BYTES:
            return None, 'response_too_large'
        body = bytearray()
        while True:
            remaining(deadline)
            chunk = response.read1(min(65536, MAX_RESPONSE_BYTES + 1 - len(body)))
            remaining(deadline)
            if not chunk:
                break
            if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                return None, 'response_too_large'
            body.extend(chunk)
        if response.length not in (None, 0):
            return None, 'invalid_response'
        data = json.loads(body.decode('utf-8'))
        result = _report(data)
        remaining(deadline)
        return result, None
    except TimeoutError:
        return None, 'timeout'
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, http.client.HTTPException):
        return None, 'invalid_response'
    except OSError:
        return None, 'upstream_error'
    finally:
        try:
            if response is not None:
                response.close()
        finally:
            if conn is not None:
                conn.close()
