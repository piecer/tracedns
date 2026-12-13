"""Probe only the local process; preserve the configured Host, never follow redirects."""
from http.client import HTTPConnection
import os
from urllib.parse import urlsplit


def main():
    authority = urlsplit(os.environ['TRACEDNS_PUBLIC_ORIGIN']).netloc
    connection = HTTPConnection('127.0.0.1', 8000, timeout=3)
    try:
        connection.request('GET', '/healthz', headers={'Host': authority})
        response = connection.getresponse()
        return 0 if response.status == 200 and response.read(64) == b'{"status":"ok"}' else 1
    finally:
        connection.close()


if __name__ == '__main__':
    raise SystemExit(main())
