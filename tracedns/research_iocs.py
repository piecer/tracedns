"""Read only explicitly supported, local CSV families and an optional full export."""
import argparse
from contextlib import contextmanager
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys

from .research_evidence import Invalid, SnapshotIndex, compare, normalize

MAX_BYTES = 2 * 1024 * 1024
MAX_JSON = 8 * 1024 * 1024
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
HEADERS = {
    'domains.csv': {
        'domain,c2_method,first_seen,status,notes', 'domain,c2_method,observed,status,notes',
        'domain,role,first_seen,status,notes', 'domain,role,registered,description',
        'domain,type,first_seen,source,notes', 'domain,type,first_seen,status,notes',
    },
    'ips.csv': {
        'ip,asn,role,first_seen,notes', 'ip,port,asn,org,country,role,first_seen,notes',
        'ip,port,role,asn_org,country,first_seen,status,notes', 'ip,port,role,first_seen,status,notes',
        'ip,port,role,hosting,first_seen,status,notes', 'ip,port,role,hosting,observed,status,notes',
        'ip,port,type,asn,org,country,first_seen,status,notes', 'ip,role,hosting,description',
    },
    'relays.csv': {'server_num,label,ip,port,provider,asn,cc'},
}


@contextmanager
def directory(path, parent=None):
    # Pin every component, including the caller-supplied root. No symlink traversal.
    fd = parent
    try:
        for part in Path(path).parts or ('.',):
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            if fd != parent:
                os.close(fd)
            fd = child
        yield fd
    except OSError:
        raise Invalid('unsafe_path') from None
    finally:
        if fd != parent:
            os.close(fd)


def read_regular(parent, name, limit, source):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise Invalid('unsafe_path', source)
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            current = os.fstat(fd)
            if not stat.S_ISREG(current.st_mode) or not os.path.samestat(info, current):
                raise Invalid('unsafe_path', source)
            data = stream.read(limit + 1)
    except OSError:
        raise Invalid('unsafe_path', source) from None
    if len(data) > limit:
        raise Invalid('byte_limit', source)
    return data


def csv_files(root):
    with directory(root) as base, os.scandir(base) as families:
        for family in families:
            if family.name.startswith('.'):
                continue
            if family.is_symlink():
                raise Invalid('unsafe_path')
            if not family.is_dir(follow_symlinks=False):
                continue
            with directory(family.name, base) as child:
                try:
                    os.stat('iocs', dir_fd=child, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                with directory('iocs', child) as iocs:
                    for name in HEADERS:
                        try:
                            os.stat(name, dir_fd=iocs, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        if not TOKEN.fullmatch(family.name):
                            raise Invalid('family')
                        yield iocs, name, f'{family.name}/iocs/{name}'


def records(data, name, source, remaining):
    # Count physical bytes, including quotes and embedded newlines, before handing
    # each line to csv.reader. Keep the start line for human source references.
    def lines():
        nonlocal size
        for line in io.BytesIO(data):
            size += len(line)
            if size > 8192:
                raise Invalid('record_limit', source, start)
            yield line.decode('utf-8-sig' if start == 1 else 'utf-8')

    reader = csv.reader(lines(), strict=True)
    start, size = 1, 0
    try:
        header = next(reader, [])
        if len(header) > 16 or header not in [h.split(',') for h in HEADERS[name]]:
            raise Invalid('header', source, start)
        while True:
            start, size = reader.line_num + 1, 0
            row = next(reader, None)
            if row is None:
                break
            if len(row) != len(header) or any('\0' in value for value in row):
                raise Invalid('row', source, start)
            if remaining == 0:
                raise Invalid('row_limit', source, start)
            remaining -= 1
            yield normalize(dict(zip(header, row)), source, start)
    except UnicodeDecodeError:
        raise Invalid('encoding', source, start) from None
    except csv.Error:
        raise Invalid('row', source, start) from None


def load(root):
    files = {}
    budget, remaining = MAX_BYTES, 5000
    for parent, name, source in csv_files(root):
        if len(files) == 64:
            raise Invalid('file_limit', source)
        data = read_regular(parent, name, budget, source)
        budget -= len(data)
        items = list(records(data, name, source, remaining))
        remaining -= len(items)
        files[source] = (hashlib.sha256(data).hexdigest(), items)
    return files


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Invalid('results')
    return result


def reject_constant(_):
    raise Invalid('results')


def load_results(path):
    with directory(path.parent) as parent:
        data = read_regular(parent, path.name, MAX_JSON, '-')
    try:
        doc = json.loads(data.decode('utf-8-sig'), object_pairs_hook=unique_object, parse_constant=reject_constant)
        return SnapshotIndex(doc)
    except Invalid:
        raise
    except (ValueError, RecursionError):
        raise Invalid('results') from None


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise Invalid('arguments')


def produce(argv):
    parser = Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--previous-root', type=Path)
    parser.add_argument('--previous-revision')
    parser.add_argument('--results', type=Path)
    args = parser.parse_args(argv)
    if ((args.previous_root is None) != (args.previous_revision is None)
            or not TOKEN.fullmatch(args.revision)
            or (args.previous_revision is not None and not TOKEN.fullmatch(args.previous_revision))):
        raise Invalid('arguments')
    current = load(args.root)
    previous = load(args.previous_root) if args.previous_root is not None else {}
    index = load_results(args.results) if args.results else None
    doc = compare(current, previous, args.revision, args.previous_revision, index)
    output = json.dumps(doc, sort_keys=True, separators=(',', ':'), allow_nan=False).encode() + b'\n'
    if len(output) > MAX_JSON:
        raise Invalid('output_limit')
    return output


def main(argv=None):
    try:
        output = produce(argv)
    except Invalid as error:
        print(*error.args, file=sys.stderr)
        return 2
    sys.stdout.buffer.write(output)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
