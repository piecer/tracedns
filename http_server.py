#!/usr/bin/env python3
"""HTTP server bootstrap and shared-state wiring for TraceDNS UI/API."""

import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from http_api_handlers import attach_api_handlers
from history_manager import history_file_path
from monitor.runtime_state import bump_state_version, state_lock


def purge_removed_domains_state(current_results, history, history_dir, removed_domains):
    """Purge in-memory and on-disk history state for removed domains."""
    removed = [str(d or '').strip() for d in (removed_domains or []) if str(d or '').strip()]
    if not removed:
        return
    removed_any = False
    missing = object()
    with state_lock():
        for domain in removed:
            try:
                if isinstance(current_results, dict) and current_results.pop(domain, missing) is not missing:
                    removed_any = True
            except Exception:
                pass
            try:
                if isinstance(history, dict) and history.pop(domain, missing) is not missing:
                    removed_any = True
            except Exception:
                pass
        if removed_any:
            bump_state_version()
    for domain in removed:
        try:
            if history_dir:
                fp = history_file_path(history_dir, domain)
                if os.path.isfile(fp):
                    os.remove(fp)
        except Exception:
            pass


def load_frontend_html():
    """Load primary frontend HTML; fallback to dashboard when unavailable."""
    base = os.path.dirname(__file__)
    dashboard_path = os.path.join(base, "dns_dashboard.html")
    frontend_path = os.path.join(base, "dns_frontend.html")
    for p in (frontend_path, dashboard_path):
        try:
            with open(p, "r", encoding="utf-8") as f:
                return f.read()
        except Exception:
            continue
    return "<html><body>Frontend missing</body></html>"


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """Threaded HTTP server with a fixed upper bound on active handlers."""

    daemon_threads = True

    def __init__(self, *args, max_workers=64, request_timeout=15, **kwargs):
        self._background_services = []
        self._background_stopped = False
        self._background_closed = False
        self._security_anchor = None
        super().__init__(*args, **kwargs)
        self._request_slots = threading.BoundedSemaphore(max(1, int(max_workers)))
        self.request_timeout = max(1.0, float(request_timeout))
        try:
            open_anchor = getattr(self.RequestHandlerClass, 'open_security_anchor', None)
            if open_anchor is not None:
                self._security_anchor = open_anchor()
            for service in getattr(self.RequestHandlerClass, 'background_services', ()):
                self._background_services.append(service)
                service.start()
        except BaseException:
            self.server_close()
            raise

    def _stop_background_admission(self):
        if not self._background_stopped:
            self._background_stopped = True
            for service in self._background_services:
                service.stop_admission()

    def shutdown(self):
        self._stop_background_admission()
        super().shutdown()

    def server_close(self):
        try:
            self._close_services()
        finally:
            if self._security_anchor is not None:
                self._security_anchor.close()
                self._security_anchor = None

    def _close_services(self):
        self._stop_background_admission()
        super().server_close()
        if not self._background_closed:
            self._background_closed = True
            deadline = time.monotonic() + 3.0
            jobs = getattr(self.RequestHandlerClass, 'relationship_jobs', None)
            services = sorted(self._background_services, key=lambda service: service is not jobs)
            self.background_shutdown = [
                service.close(timeout=min(
                    3.0 if service is jobs else 1.0,
                    max(0.0, deadline - time.monotonic()),
                ))
                for service in services
            ]

    def process_request(self, request, client_address):
        request.settimeout(self.request_timeout)
        if not self._request_slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


def make_handler(shared_config, config_lock, config_path, history_dir, current_results, history, max_body_bytes=None,
                 *, security_store=None, public_origin='', insecure_http=False,
                 allow_insecure_remote_http=False, trusted_proxies=(), state_repository=None, config_service=None,
                 delivery_health=None, delivery_diagnostics=None):
    """Create configured HTTP request handler class bound to runtime state.

    ``max_body_bytes`` defaults to ``resolve_max_body_length()`` when omitted.
    """
    frontend_html = load_frontend_html()
    from http_api.enrichment import BackgroundEnrichment
    from http_api.domain_vt_jobs import DomainVTJobs
    from http_api.domain_vt_http import lookup_ip
    from http_api.read_source import create_read_model
    from http_api_handlers import get_ip_report
    from http_api.relationship_handlers import RelationshipJobService
    relationship_jobs = RelationshipJobService()
    from monitor.repository import MonitorStateRepository
    if state_repository is None:
        with config_lock:
            state_repository = MonitorStateRepository(current_results, history, history_dir,
                                                      shared_config.get('domains') or [])
    enrichment = BackgroundEnrichment(get_ip_report)
    read_model = create_read_model(shared_config, config_lock, current_results, history)

    class ConfigHandler(BaseHTTPRequestHandler):
        pass

    with config_lock:
        local_ai_settings = shared_config.get('local_ai')
        if type(local_ai_settings) is dict:
            local_ai_settings = dict(local_ai_settings)
    handler = attach_api_handlers(
        ConfigHandler,
        frontend_html=frontend_html,
        shared_config=shared_config,
        config_lock=config_lock,
        config_path=config_path,
        history_dir=history_dir,
        current_results=current_results,
        history=history,
        purge_removed_domains_state=purge_removed_domains_state,
        max_body_bytes=max_body_bytes,
        background_enrichment=enrichment,
        read_model=read_model,
        state_repository=state_repository,
        relationship_jobs=relationship_jobs,
        config_service=config_service,
        delivery_health=delivery_health,
        delivery_diagnostics=delivery_diagnostics,
        local_ai_settings=local_ai_settings,
        local_ai_security_store=security_store,
    )
    handler.relationship_jobs = relationship_jobs
    handler.domain_vt_jobs = DomainVTJobs(lookup_ip)
    handler.background_services = (enrichment, read_model, relationship_jobs, handler.domain_vt_jobs)
    if handler.local_ai is not None:
        handler.background_services += (handler.local_ai,)
    from security.http import HttpSecurity, secure_handler
    from security.store import SecurityStore
    if isinstance(security_store, SecurityStore):
        handler.open_security_anchor = security_store.open_wal_anchor
    service = HttpSecurity(security_store, public_origin, insecure_http, trusted_proxies,
                           allow_insecure_remote_http)
    return secure_handler(handler, service)
