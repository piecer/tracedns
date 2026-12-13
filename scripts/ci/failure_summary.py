"""Render diagnostic counts only; never copy artifact text to the step summary."""
from collections import Counter
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import stat
import sys
from xml.parsers import expat


MAX_ENTRIES = 4096
MAX_FILES = 128
MAX_DEPTH = 6
MAX_TOTAL = 16 * 1024 * 1024
MAX_XML = 4 * 1024 * 1024
MAX_JSON = 256 * 1024
MAX_SAMPLES = 8
MAX_RECORDS = 16  # tests/local_ai_privacy_diagnostics.py:_Records
OUTCOMES = ('returned', 'assertion_failed', 'timeout', 'raised')
PHASES = ('load', 'commit', 'response')
EVENTS = ('reject', 'slice_full', 'terminal', 'UnicodeError', 'other', 'check_failed')
CODES = ('invalid', 'deadline', 'capacity', 'lock_busy', 'mutation', 'stopped')


# Match actual pytest identities, not failure messages or fragments of test IDs.
CATALOG = 'tests.test_ai_settings_catalog_readiness'
CATEGORIES = {
    (CATALOG, 'test_decoder_waits_for_catalog_application[startup]'): 'catalog startup',
    (CATALOG, 'test_decoder_waits_for_catalog_application[reload]'): 'catalog reload',
    (CATALOG, 'test_decoder_success_path_reports_the_real_failed_envelope'): 'inner assertion control',
    **{('tests.test_ai_settings_body_retirement', f'test_ai_settings_body_observer_drains_before_retirement[{mode}]'):
       'inner assertion control' for mode in ('body-failure', 'primary-and-body', 'mixed-failure')},
    **{('tests.test_ai_settings_application_browser', f'test_actual_ai_settings_privacy_refusal_browser[{phase}]'):
       'privacy refusal control' for phase in ('initial', 'final', 'final-key')},
}


def reject(*_):
    raise ValueError


def junit(data):
    # Stream only element boundaries. A bad suffix discards the whole report.
    counts = Counter(reports=1)
    stack = []
    outcomes = set()
    category = None
    elements = 0

    def start(tag, attrs):
        nonlocal category, elements
        elements += 1
        if len(stack) >= 32 or elements > 50000:
            reject()
        if not stack and tag not in ('testsuites', 'testsuite'):
            reject()
        if tag == 'testcase':
            if not stack or stack[-1] != 'testsuite' or category is not None:
                reject()
            category = CATEGORIES.get((attrs.get('classname'), attrs.get('name')), 'other')
            outcomes.clear()
        elif stack and stack[-1] == 'testcase' and tag in ('failure', 'error', 'skipped'):
            outcomes.add(tag)
        stack.append(tag)

    def end(tag):
        nonlocal category
        stack.pop()
        if tag == 'testcase' and category is not None:
            counts['cases'] += 1
            counts.update(outcomes)
            if 'failure' in outcomes or 'error' in outcomes:
                counts[category] += 1
            elif not outcomes:
                counts['passed ' + category] += 1
            category = None

    parser = expat.ParserCreate('UTF-8')
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = parser.ExternalEntityRefHandler = reject
    parser.StartElementHandler, parser.EndElementHandler = start, end
    parser.Parse(data, True)
    return counts


def milliseconds(value):
    if type(value) not in (float, int) or not -86400 <= value <= 86400:
        return 'unknown'
    return f'{value * 1000:.3f}'


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        reject()
    return obj


def settings(data, counts, samples):
    doc = json.loads(data.decode('utf-8'), parse_constant=reject, object_pairs_hook=unique_object)
    keys = {'outcome', 'settings_http', 'settings_encode', 'privacy_diagnostics'}
    if not isinstance(doc, dict) or not doc.keys() & keys:
        reject()
    if doc.get('capture_failed') is not False or doc.get('sources_unchanged') is not True:
        counts['incomplete'] += 1

    def records(name, parent=doc):
        pool = parent.get(name) if isinstance(parent, dict) else None
        rows = pool.get('records') if isinstance(pool, dict) else None
        if not isinstance(pool, dict) or not isinstance(rows, list):
            counts['incomplete'] += 1
            return
        # Keep stream presence separate from JUnit's failure/error counters.
        counts['stream ' + name] += 1
        if (len(rows) > MAX_RECORDS or type(pool.get('count')) is not int or pool['count'] != len(rows)
                or any(pool.get(k) is not False for k in ('capture_failed', 'truncated', 'contended'))):
            counts['incomplete'] += 1
        for row in rows[:MAX_RECORDS]:
            if isinstance(row, dict):
                if row.get('capture_failed', False) is not False:
                    counts['incomplete'] += 1
                yield row
            else:
                counts['incomplete'] += 1

    def label(value, choices, optional=False):
        if isinstance(value, str) and value in choices:
            return value
        if not optional or value is not None:
            counts['incomplete'] += 1
        return 'unknown'

    outcome = label(doc.get('outcome'), OUTCOMES)
    counts['invocations'] += 1
    counts[outcome] += 1
    # The job endpoint can return 200 for a failed job. Count observations,
    # not distinct jobs, and never treat these as settings failures.
    polls = 0
    if 'job_http' in doc:
        for row in records('failure', doc['job_http']):
            if (row.get('requestKind') == 'poll' and type(row.get('httpStatus')) is int
                    and row['httpStatus'] == 200 and row.get('status') == 'failed'
                    and row.get('errorCode') == 'privacy_unavailable'):
                polls += 1
    counts['job_privacy_polls'] += polls
    commits = []
    for row in records('settings_http'):
        status = row.get('status')
        if type(status) is not int or not 100 <= status <= 599 or row.get('capture_missing', False) is not False:
            counts['incomplete'] += 1
        if type(status) is int and status == 503:
            counts['503'] += 1
            if row.get('code') == 'privacy_unavailable':
                counts['privacy'] += 1
                value = row.get('committed')
                commit = 'true' if value is True else 'false' if value is False else 'unknown'
                if commit == 'unknown':
                    counts['incomplete'] += 1
                commits.append(commit)
                counts['committed ' + commit] += 1
            elif not isinstance(row.get('code'), str):
                counts['incomplete'] += 1

    raised = set()
    for row in records('settings_encode'):
        if row.get('outcome') == 'raised':
            phase = label(row.get('phase'), PHASES)
            raised.add(phase)
            counts['encode ' + phase] += 1
        elif row.get('outcome') != 'returned' or row.get('phase') not in PHASES:
            counts['incomplete'] += 1

    # One invocation may contain multiple requests. Do not zip these streams.
    committed = '/'.join(sorted(set(commits))) or 'unknown'
    phases = '/'.join(sorted(raised)) or 'none observed'
    before = len(samples)
    for row in records('privacy_diagnostics'):
        event = label(row.get('event'), EVENTS)
        if event == 'check_failed':  # post-unwind marker, not a second native refusal
            continue
        phase = label(row.get('phase'), ('check', 'capture', 'final_fence'))
        code = label(row.get('code'), CODES, optional=True)
        terminal = label(row.get('terminal_status'), CODES, optional=True)
        remaining = milliseconds(row.get('remaining_s'))
        slice_remaining = milliseconds(row.get('slice_remaining_s'))
        if row.get('capture_missing', False) is not False or 'unknown' in (remaining, slice_remaining):
            counts['incomplete'] += 1
        samples.append((outcome == 'returned',
                        f'- outcome={outcome}, privacy_503={len(commits)}, committed={committed}, raised={phases}; '
                        f'job_privacy_polls={polls}, event={event}, phase={phase}, code={code}, terminal_status={terminal}, '
                        f'remaining_ms={remaining}, slice_remaining_ms={slice_remaining}'))
    if commits and len(samples) == before:
        counts['incomplete'] += 1


@contextmanager
def directory(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def scan(root, counts, samples):
    # Keep every lookup relative to a pinned directory, including root ancestors.
    entries_left, files_left, bytes_left = MAX_ENTRIES, MAX_FILES, MAX_TOTAL

    def visit(parent, depth, settings_dir=False):
        nonlocal entries_left, files_left, bytes_left
        if settings_dir:
            counts['settings_dirs'] += 1
        with os.scandir(parent) as entries:
            for entry in entries:
                if not entries_left or not files_left:
                    counts['partial'] += 1
                    return
                entries_left -= 1
                try:
                    mode = entry.stat(follow_symlinks=False).st_mode
                    if stat.S_ISDIR(mode):
                        if depth >= MAX_DEPTH:
                            reject()
                        with directory(parent, entry.name) as child:
                            visit(child, depth + 1, entry.name.startswith('settings-'))
                        continue
                    if not stat.S_ISREG(mode):
                        reject()
                    server = settings_dir and entry.name == 'server.json'
                    if not server and not entry.name.endswith('.xml'):
                        continue
                    files_left -= 1
                    fd = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                    with os.fdopen(fd, 'rb', buffering=0) as handle:
                        info = os.fstat(fd)
                        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                            reject()
                        size = info.st_size
                        if not 0 < size <= (MAX_JSON if server else MAX_XML) or size + 1 > bytes_left:
                            reject()
                        bytes_left -= size + 1
                        data = handle.read(size + 1)
                        if len(data) != size:
                            reject()
                    if server:
                        settings(data, counts, samples)
                    else:
                        counts.update(junit(data))
                except (OSError, ValueError, RecursionError, expat.ExpatError):
                    counts['partial'] += 1

    try:
        with ExitStack() as stack:
            parts = Path(root).parts or ('.',)
            if not root or len(parts) > 64 or '..' in parts:
                reject()
            parent = None
            for part in parts:
                parent = stack.enter_context(directory(parent, part))
            visit(parent, 0)
    except (OSError, ValueError):
        counts['partial'] += 1


def report_junit(counts):
    if not counts['reports']:
        print('- JUnit: unavailable (missing or invalid).')
        return
    print(f"- JUnit: reports={counts['reports']}, cases={counts['cases']}, failed={counts['failure']}, "
          f"errors={counts['error']}, skipped={counts['skipped']}")
    categories = sorted(set(CATEGORIES.values()) | {'other'})
    if counts['failure'] or counts['error']:
        print('- Failed or errored cases: ' + ', '.join(f'{k}={counts[k]}' for k in categories if counts[k]))
    print(f"- Passed negative controls: inner assertion={counts['passed inner assertion control']}, "
          f"privacy refusal={counts['passed privacy refusal control']}")


def report_settings(counts, samples):
    if not counts['invocations']:
        print('- Settings: unavailable (missing or invalid).')
        return
    outcomes = OUTCOMES + ('unknown',)
    print(f"- Settings: invocations={counts['invocations']}, " + ', '.join(f'{k}={counts[k]}' for k in outcomes))
    print('- Inner outcomes can include expected negative controls; these counts are not JUnit failures.')
    if counts['job_privacy_polls']:
        print(f"- HTTP 200 failed job polls with privacy_unavailable={counts['job_privacy_polls']}")
    if counts['stream settings_http']:
        print(f"- HTTP 503={counts['503']}, privacy_unavailable={counts['privacy']} "
              f"(committed true={counts['committed true']}, false={counts['committed false']}, "
              f"unknown={counts['committed unknown']})")
    else:
        print('- Settings HTTP: unavailable.')
    if counts['stream settings_encode']:
        print('- Raised encodes: ' + ', '.join(f"{k}={counts['encode ' + k]}" for k in PHASES + ('unknown',)))
    else:
        print('- Raised encodes: unavailable.')
    if samples:
        print(f'\nPrivacy observations (showing {min(MAX_SAMPLES, len(samples))} of {len(samples)}). '
              'Each event includes invocation-level counts, not a request or test match:\n')
        for _, line in sorted(samples)[:MAX_SAMPLES]:
            print(line)
    elif not counts['stream privacy_diagnostics'] or counts['privacy'] or counts['job_privacy_polls']:
        print('- Privacy diagnostics: unavailable.')
    else:
        print('- Privacy diagnostics: no native events observed.')
    if counts['incomplete'] or counts['settings_dirs'] != counts['invocations']:
        print('- Partial settings diagnostics: counts reflect available records only.')


def summary(root):
    counts = Counter()
    samples = []
    scan(root, counts, samples)
    major, minor, micro = sys.version_info[:3]
    print('### CI failure evidence\n')
    print(f'- Summary interpreter: Python {major}.{minor}.{micro}')
    report_junit(counts)
    report_settings(counts, samples)
    if counts['partial']:
        print('- Partial scan: unsafe, invalid, unreadable or over-limit evidence omitted.')


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('Usage: python scripts/ci/failure_summary.py ARTIFACTS')
    summary(sys.argv[1])
