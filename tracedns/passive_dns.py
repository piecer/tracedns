"""Compare two supplied DNS log views. No lookups, configuration or archive access."""
import csv
from hashlib import sha256
import ipaddress
import json
import re
import sys


MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 5000
HEADER = ['fqdn', 'rrtype', 'view', 'observed_at', 'status', 'address']
LABEL = re.compile(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?')


def _read_rows(data, views):
    if (len(views) != 2 or views[0] == views[1]
            or any(not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}', view) for view in views)):
        raise ValueError
    if len(data) > MAX_BYTES or data.count(b'\n') > MAX_ROWS + 1 or data.endswith(b'\r'):
        raise ValueError
    lines = data.decode('utf-8-sig').split('\n')
    if lines[-1] == '':
        lines.pop()
    if not 2 <= len(lines) <= MAX_ROWS + 1:
        raise ValueError
    for index, line in enumerate(lines):
        line = line.removesuffix('\r')
        if len(line) > 1024 or not line.isascii() or not line.isprintable():
            raise ValueError
        row = next(csv.reader([line], strict=True))
        if index == 0:
            if row != HEADER:
                raise ValueError
            continue
        name, rr, view, observed, status, address = row
        name = name.removesuffix('.').lower()
        if (len(name) > 253 or '.' not in name or name.rsplit('.', 1)[1].isdigit()
                or not all(LABEL.fullmatch(label) for label in name.split('.'))
                or view not in views or rr not in ('A', 'AAAA') or not re.fullmatch('[1-9][0-9]{0,11}', observed)):
            raise ValueError
        if status == 'ok':
            if '%' in address:
                raise ValueError
            address = str((ipaddress.IPv4Address if rr == 'A' else ipaddress.IPv6Address)(address))
        elif status not in ('nodata', 'nxdomain', 'error') or address:
            raise ValueError
        yield (name, rr), view, int(observed), status, address


def compare(data, views):
    observations, latest = {}, {}
    count = 0
    for key, view, when, status, address in _read_rows(data, views):
        count += 1
        seen, addresses = observations.setdefault((key, view, when), (status, set()))
        if status != seen:
            raise ValueError
        if address:
            addresses.add(address)
        times = latest.setdefault(key, {})
        times[view] = max(when, times.get(view, 0))

    def side(key, view):
        when = latest[key].get(view)
        if when is None:
            return None
        status, addresses = observations[key, view, when]
        return {'observed_at': when, 'status': status, 'addresses': sorted(addresses)}

    items = []
    counts = dict(same=0, different=0, not_compared=0)
    for key in sorted(latest):
        left, right = (side(key, view) for view in views)
        comparison, same_time = 'not_compared', None
        if left and right:
            same_time = left['observed_at'] == right['observed_at']
            if 'error' not in (left['status'], right['status']):
                equal = left['status'] == right['status'] and left['addresses'] == right['addresses']
                comparison = 'same' if equal else 'different'
        counts[comparison] += 1
        items.append(dict(fqdn=key[0], rrtype=key[1], left=left, right=right,
                          same_time=same_time, comparison=comparison))
    return dict(version='passive-dns/v1', input_sha256=sha256(data).hexdigest(), input_rows=count,
                views=views, counts=counts, items=items)


def main():
    if sys.argv[1:] == ['--help']:
        print('python -m tracedns.passive_dns LEFT_VIEW RIGHT_VIEW < observations.csv')
        print('Header:', ','.join(HEADER))
        return 0
    try:
        if len(sys.argv) != 3:
            raise ValueError
        report = compare(sys.stdin.buffer.read(MAX_BYTES + 1), sys.argv[1:])
    except (ValueError, csv.Error, OSError):
        print('invalid_passive_dns_input', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True, separators=(',', ':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
