"""Adapt worker-owned snapshots to the same projections used by live reads."""
from config_manager import domain_storage_name, normalize_domains

from .domain_analysis import build_domain_map, project_domain_rows
from .ip_projection import project_ip_rows as build_ip_rows

__all__ = ['build_domain_rows', 'build_ip_rows']


def build_domain_rows(current_snapshot, history_meta_snapshot, cfg_domains, report_for=None):
    domains = build_domain_map(normalize_domains(cfg_domains), current_snapshot, history_meta_snapshot, domain_storage_name)
    return project_domain_rows(domains, report_for or (lambda ip: None))
