"""
VirusTotal IP reputation lookup with simple on-disk caching.

Usage:
- Set environment variable `VIRUSTOTAL_API_KEY` to your VT API key, OR
- Call `set_api_key(key)` to set the API key programmatically.
- Call `get_ip_report(ip)` which returns a dict with minimal fields or None if unavailable.

Notes:
- Cache TTL default: 24 hours.
- Uses stdlib `urllib.request` so no extra dependencies are required.
- For bulk lookups, use `cache_write_batch()` to flush cache file once at the end.
"""
import atexit
import os
import json
import math
import time
import threading
import tempfile
import urllib.request
import urllib.error
from contextlib import contextmanager

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback has no cross-process flock.
    fcntl = None

CACHE_FILE = os.environ.get('TRACEDNS_VT_CACHE_FILE') or os.path.join(os.path.dirname(__file__), 'vt_cache.json')
_DEFAULT_CACHE_TTL_SECONDS = int(os.environ.get('VT_CACHE_TTL_SECONDS', str(60 * 60 * 24)))
CACHE_TTL = _DEFAULT_CACHE_TTL_SECONDS  # default 24h
API_KEY_ENV = 'VIRUSTOTAL_API_KEY'

# Global API key holder (can be set via set_api_key() or environment variable)
_GLOBAL_API_KEY = None

# load cache
try:
    with open(CACHE_FILE, 'r', encoding='utf-8') as f:
        _CACHE = json.load(f)
except Exception:
    _CACHE = {}

_CACHE_LOCK = threading.Lock()
_CACHE_WRITER_LOCK = threading.Lock()
_CACHE_GENERATION = 0
_CACHE_DIRTY = False
_CACHE_BATCH_DEPTH = 0
_CACHE_INFLIGHT = {}


class _Flight(threading.Event):
    def __init__(self):
        super().__init__()
        self._vt_report: dict | None = None
        self._vt_error_code: str | None = 'unavailable'


def _reap_finished_flights():
    # Called only under _CACHE_LOCK; event completion means native owner returned.
    for ip, flight in list(_CACHE_INFLIGHT.items()):
        if flight.is_set():
            _CACHE_INFLIGHT.pop(ip, None)


def set_api_key(api_key):
    """
    설정에서 제공된 VT API Key를 설정합니다.
    
    Args:
        api_key (str): VirusTotal API 키
    """
    global _GLOBAL_API_KEY
    if api_key and isinstance(api_key, str):
        _GLOBAL_API_KEY = api_key.strip()
    else:
        _GLOBAL_API_KEY = None


def set_cache_ttl_days(days):
    """Set VT cache TTL using day units. Returns normalized days or None."""
    global CACHE_TTL
    try:
        d = int(str(days).strip())
    except Exception:
        return None
    if d < 1:
        return None
    if d > 3650:
        d = 3650
    CACHE_TTL = int(d * 86400)
    return d


def get_cache_ttl_days():
    """Return current VT cache TTL in whole days (minimum 1)."""
    try:
        secs = int(CACHE_TTL)
    except Exception:
        secs = int(_DEFAULT_CACHE_TTL_SECONDS)
    if secs <= 0:
        return 1
    return max(1, int((secs + 86399) // 86400))


def get_runtime_config():
    """Return mutable VT settings that process workers refresh per task."""
    return {'api_key': _GLOBAL_API_KEY, 'cache_ttl': int(CACHE_TTL)}


def apply_runtime_config(config):
    """Apply a parent-process VT settings snapshot inside a worker process."""
    global CACHE_TTL
    config = config if isinstance(config, dict) else {}
    set_api_key(config.get('api_key'))
    try:
        ttl = int(config.get('cache_ttl'))
    except (TypeError, ValueError):
        return
    if ttl > 0:
        CACHE_TTL = ttl


@contextmanager
def _cache_file_lock():
    with open(f'{CACHE_FILE}.lock', 'a+b') as lock_file:
        if fcntl is not None:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _merge_cache(target, source):
    """Merge entry snapshots, retaining the newest observation per IP."""
    for ip, entry in source.items():
        if not isinstance(entry, dict):
            continue
        persisted = target.get(ip)
        if (not isinstance(persisted, dict)
                or int(entry.get('fetched_at', 0)) >= int(persisted.get('fetched_at', 0))):
            target[ip] = entry


def _save_cache_locked():
    """Writer-lock-only helper: NEVER hold the memory mutex during file I/O."""
    global _CACHE_DIRTY
    with _CACHE_LOCK:
        snapshot = dict(_CACHE)
        generation = _CACHE_GENERATION
    tmp_path = None
    try:
        with _cache_file_lock():
            try:
                with open(CACHE_FILE, 'r', encoding='utf-8') as existing_file:
                    existing = json.load(existing_file)
            except (FileNotFoundError, json.JSONDecodeError):
                existing = {}
            merged = dict(existing) if isinstance(existing, dict) else {}
            _merge_cache(merged, snapshot)
            # Exclusive creation: never truncate/remove another writer's staging file.
            fd, tmp_path = tempfile.mkstemp(prefix='.vt-cache-', dir=os.path.dirname(CACHE_FILE) or '.')
            try:
                stream = os.fdopen(fd, 'w', encoding='utf-8')
            except BaseException:
                os.close(fd)
                raise
            with stream as f:
                json.dump(merged, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, CACHE_FILE)
            tmp_path = None
        with _CACHE_LOCK:
            # A network result may have arrived while flock/fsync was blocked.
            # Merge back, never clear that result or its persistence obligation.
            current = dict(_CACHE)
            _merge_cache(merged, current)
            _CACHE.update(merged)
            if _CACHE_GENERATION == generation:
                _CACHE_DIRTY = False
        return True
    except Exception:
        return False
    finally:
        if tmp_path is not None:
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def flush_cache(force=False):
    """Serialize writers separately; memory hits never wait for flock or disk."""
    with _CACHE_WRITER_LOCK:
        with _CACHE_LOCK:
            if (not force) and (not _CACHE_DIRTY):
                return False
        return _save_cache_locked()


def begin_cache_batch():
    """Start a batch section to defer disk writes until end_cache_batch()."""
    global _CACHE_BATCH_DEPTH
    with _CACHE_LOCK:
        _CACHE_BATCH_DEPTH += 1
        return _CACHE_BATCH_DEPTH


def end_cache_batch(flush=True):
    """Finish a batch section and flush once when the outermost batch ends."""
    global _CACHE_BATCH_DEPTH
    should_flush = False
    with _CACHE_LOCK:
        if _CACHE_BATCH_DEPTH > 0:
            _CACHE_BATCH_DEPTH -= 1
        if flush and _CACHE_BATCH_DEPTH == 0 and _CACHE_DIRTY:
            should_flush = True
    if should_flush:
        return flush_cache(force=True)
    return False


@contextmanager
def cache_write_batch(flush=True):
    """Context manager for deferring vt_cache.json write until the block ends."""
    begin_cache_batch()
    try:
        yield
    finally:
        end_cache_batch(flush=flush)


def _fetch_from_vt(ip, api_key):
    """Query VirusTotal API v3 for an IP address. Returns parsed minimal result or None."""
    url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
    req = urllib.request.Request(url)
    req.add_header('x-apikey', api_key)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode('utf-8'))
            # Parse essential fields
            attrs = data.get('data', {}).get('attributes', {})
            stats = attrs.get('last_analysis_stats', {})
            last_analysis_date = attrs.get('last_analysis_date')
            result = {
                'malicious': int(stats.get('malicious', 0)),
                'suspicious': int(stats.get('suspicious', 0)),
                'harmless': int(stats.get('harmless', 0)),
                'undetected': int(stats.get('undetected', 0)) if 'undetected' in stats else None,
                'last_analysis_date': last_analysis_date,
                'as_owner': attrs.get('as_owner'),
                'asn': attrs.get('asn'),
                'country': attrs.get('country'),
                'raw': data,
            }
            return result
    except urllib.error.HTTPError as e:
        # Non-200 responses
        return None
    except Exception:
        return None


def _diagnostics(diagnostics):
    target = diagnostics if diagnostics is not None else {}
    target.clear()
    target.update(error_code=None, cache_wait_ms=0.0, inflight_wait_ms=0.0,
                  lookup_ms=0.0, flush_ms=0.0)
    return target


def _elapsed(diagnostics, key, start):
    diagnostics[key] = min(20000.0, diagnostics[key] + max(0.0, (time.monotonic() - start) * 1000))


def _deadline_cache_lock(deadline, diagnostics):
    start = time.monotonic()
    seconds = deadline - start
    acquired = seconds > 0 and _CACHE_LOCK.acquire(timeout=min(seconds, threading.TIMEOUT_MAX))
    _elapsed(diagnostics, 'cache_wait_ms', start)
    if not acquired:
        diagnostics['error_code'] = 'cache_busy' if seconds > 0 else 'timeout'
    return acquired


def _get_ip_report_deadline(ip, force, cache_only, deadline, diagnostics):
    """Bounded waits and deferred persistence; no auxiliary/background threads.

    Native getaddrinfo/connect cannot be forcibly interrupted. The invoking
    service must keep its physical slot until this function actually returns.
    Dirty results persist on an explicit/legacy flush or graceful shutdown.
    """
    global _CACHE_DIRTY, _CACHE_GENERATION
    import vt_transport

    if not isinstance(deadline, (float, int)) or not math.isfinite(deadline) or time.monotonic() >= deadline:
        diagnostics['error_code'] = 'timeout'
        return None
    api_key = _GLOBAL_API_KEY or os.environ.get(API_KEY_ENV)
    if not api_key:
        diagnostics['error_code'] = 'disabled'
        return None
    if not _deadline_cache_lock(deadline, diagnostics):
        return None
    try:
        if time.monotonic() >= deadline:
            diagnostics['error_code'] = 'timeout'
            return None
        entry = _CACHE.get(ip)
        if entry and not force and int(time.time()) - entry.get('fetched_at', 0) < CACHE_TTL:
            report = entry.get('report')
            if report is None:
                diagnostics['error_code'] = 'unavailable'
            return report
        if cache_only:
            diagnostics['error_code'] = 'unavailable'
            return None
        _reap_finished_flights()
        inflight = _CACHE_INFLIGHT.get(ip)
        owner = inflight is None
        if owner:
            inflight = _Flight()
            _CACHE_INFLIGHT[ip] = inflight
    finally:
        _CACHE_LOCK.release()

    if not owner:
        started = time.monotonic()
        ready = inflight.wait(max(0.0, deadline - started))
        _elapsed(diagnostics, 'inflight_wait_ms', started)
        if not ready or time.monotonic() >= deadline:
            diagnostics['error_code'] = 'timeout'
            return None
        diagnostics['error_code'] = getattr(inflight, '_vt_error_code', 'unavailable')
        return getattr(inflight, '_vt_report', None)

    report = None
    code = 'unavailable'
    try:
        started = time.monotonic()
        try:
            report, code = vt_transport.fetch(ip, api_key, deadline)
        finally:
            _elapsed(diagnostics, 'lookup_ms', started)
        if time.monotonic() >= deadline:
            report, code = None, 'timeout'
        if report is not None:
            if not _deadline_cache_lock(deadline, diagnostics):
                report, code = None, diagnostics['error_code']
            else:
                try:
                    if time.monotonic() >= deadline:
                        report, code = None, 'timeout'
                    else:
                        _CACHE[ip] = {'fetched_at': int(time.time()), 'report': report}
                        _CACHE_GENERATION += 1
                        _CACHE_DIRTY = True
                finally:
                    _CACHE_LOCK.release()
        diagnostics['error_code'] = code
        return report
    finally:
        # Settlement needs no memory mutex; an expired follower cannot remove or
        # replace its owner. Keep identity until the transport physically returns.
        inflight._vt_report = report
        inflight._vt_error_code = code
        inflight.set()
        if _CACHE_LOCK.acquire(blocking=False):
            try:
                if _CACHE_INFLIGHT.get(ip) is inflight:
                    _CACHE_INFLIGHT.pop(ip, None)
            finally:
                _CACHE_LOCK.release()


def get_ip_report(ip, force=False, cache_only=False, *, deadline=None, diagnostics=None):
    """Return VT report for ip. If unavailable returns None.

    Cache entries are kept with a timestamp; TTL controlled by CACHE_TTL.
    API Key는 set_api_key()로 설정된 값 또는 환경 변수에서 읽습니다.
    cache_only=True 인 경우 네트워크 조회 없이 캐시 데이터만 반환합니다.
    """
    global _GLOBAL_API_KEY
    diag = _diagnostics(diagnostics)
    if deadline is not None:
        return _get_ip_report_deadline(ip, force, cache_only, deadline, diag)

    # 우선순위: set_api_key()로 설정된 값 > 환경 변수
    api_key = _GLOBAL_API_KEY or os.environ.get(API_KEY_ENV)
    
    if not api_key:
        diag['error_code'] = 'disabled'
        return None

    now = int(time.time())
    with _CACHE_LOCK:
        entry = _CACHE.get(ip)
        if entry and not force:
            ts = entry.get('fetched_at', 0)
            if now - ts < CACHE_TTL:
                report = entry.get('report')
                if report is None:
                    diag['error_code'] = 'unavailable'
                return report
        if cache_only:
            diag['error_code'] = 'unavailable'
            return None
        _reap_finished_flights()
        inflight = _CACHE_INFLIGHT.get(ip)
        if inflight is None:
            inflight = _Flight()
            _CACHE_INFLIGHT[ip] = inflight
            fetch_owner = True
        else:
            fetch_owner = False

    if not fetch_owner:
        inflight.wait()
        with _CACHE_LOCK:
            entry = _CACHE.get(ip)
            report = entry.get('report') if entry else None
            if report is None:
                diag['error_code'] = 'unavailable'
            return report

    report = None
    write_now = False
    try:
        report = _fetch_from_vt(ip, api_key)
        if report is not None:
            with _CACHE_LOCK:
                global _CACHE_DIRTY, _CACHE_GENERATION
                _CACHE[ip] = {'fetched_at': now, 'report': report}
                _CACHE_GENERATION += 1
                _CACHE_DIRTY = True
                write_now = (_CACHE_BATCH_DEPTH == 0)
    finally:
        with _CACHE_LOCK:
            _CACHE_INFLIGHT.pop(ip, None)
            inflight._vt_report = report
            inflight._vt_error_code = None if report is not None else 'unavailable'
            inflight.set()
    if report is None:
        # A missing report also represents transient network, rate-limit, and
        # server failures. Do not turn those failures into a full-TTL cache hit.
        diag['error_code'] = 'unavailable'
        return None
    # best-effort save (immediate only when not in a batch)
    if write_now:
        flush_cache(force=True)
    return report


# Best-effort flush for deferred writes during graceful shutdown.
atexit.register(flush_cache)
