"""Pure test-only exception metadata; never format exception text or locals."""
from pathlib import Path
import re
import sqlite3

# Capture native result constants once; never trust arbitrary exception strings
# or later attributes added to sqlite3. Authorizer/limit constants are not errors.
_RESULT_KINDS = frozenset('OK ERROR INTERNAL PERM ABORT BUSY LOCKED NOMEM READONLY '
                          'INTERRUPT IOERR CORRUPT NOTFOUND FULL CANTOPEN PROTOCOL '
                          'EMPTY SCHEMA TOOBIG CONSTRAINT MISMATCH MISUSE NOLFS AUTH '
                          'FORMAT RANGE NOTADB NOTICE WARNING ROW DONE'.split())
_SQLITE_NAMES = {name: value for name, value in vars(sqlite3).items()
                 if name.startswith('SQLITE_') and name.split('_')[1] in _RESULT_KINDS
                 and type(value) is int}


def error_record(error):
    record = {'type': type(error).__name__, 'frames': [], 'frames_truncated': False,
              'capture_failed': False, 'sqlite_errorcode_valid': False,
              'sqlite_errorname_valid': False}
    fields = {}
    if isinstance(error, sqlite3.Error):
        for name in ('sqlite_errorcode', 'sqlite_errorname'):
            try:
                fields[name] = getattr(error, name, None)
            except Exception:
                record['capture_failed'] = True
        code, name = fields.get('sqlite_errorcode'), fields.get('sqlite_errorname')
        if type(code) is int and 0 <= code <= 65535:
            record.update(sqlite_errorcode=code, sqlite_errorcode_valid=True)
            if type(name) is str and _SQLITE_NAMES.get(name) == code:
                record.update(sqlite_errorname=name, sqlite_errorname_valid=True)
    try:
        tb = error.__traceback__
        while tb is not None and len(record['frames']) < 16:
            code = tb.tb_frame.f_code
            record['frames'].append({'file': Path(code.co_filename).name,
                                     'function': code.co_name, 'line': tb.tb_lineno})
            tb = tb.tb_next
        record['frames_truncated'] = tb is not None
    except Exception:
        record['capture_failed'] = True
    # Keep native codes first so pytest's bounded assertion repr retains them.
    return {key: record[key] for key in (
        'type', 'sqlite_errorcode', 'sqlite_errorname', 'sqlite_errorcode_valid',
        'sqlite_errorname_valid', 'capture_failed', 'frames_truncated', 'frames')
        if key in record}


def request_id_from_log(args):
    """Accept only the two security-boundary templates and server-generated IDs."""
    if (len(args) == 2 and type(args[0]) is str and args[0] in (
            'Request failed; request_id=%s', 'Audit write failed; request_id=%s')
            and type(args[1]) is str and re.fullmatch('[0-9a-f]{32}', args[1])):
        return args[1]
    return None
