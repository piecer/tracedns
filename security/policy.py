"""Explicit method/route RBAC; unknown routes are denied."""
import re

READ = {'/config', '/results', '/decoders', '/decoders/custom', '/history', '/ip', '/ips',
        '/domains', '/domain-analysis', '/api-info', '/openapi.json'}
OPERATE = {'/resolve', '/ip', '/analyze', '/verify', '/domain-precheck', '/ip-list-analysis',
           '/ip-relationship-jobs', '/ip-relationship-analysis', '/misp/search', '/misp/event-ips'}
PAGES = {'/', '/dns_frontend.html', '/dns_dashboard.html', '/dns_frontend.js', '/dns_frontend.css',
         '/delivery_health.js', '/ai_settings.js', '/domain_verify_vt.js',
         '/ui_target_identity.js',
         '/ui_query_results.js', '/static/query_history.js',
         '/static/relationship_map.js',
         '/static/relationship_graph.js',
         '/local_ai_frontend.js', '/local_ai_frontend.css',
         '/view_feedback.js', '/static/history_view.js',
         '/static/domain_verify_view.js', '/static/research_evidence.js',
         '/delivery_resend.js', '/teams_test.js', '/delivery_diagnostics.js', '/auth_frontend.js', '/security_ui.js', '/account.html', '/audit.html',
         '/country_centroids.json', '/cytoscape.min.js', '/world_countries_110m.geojson'}
SELF_GET = {'/auth/me', '/auth/csrf', '/auth/activity', '/auth/sessions'}
SELF_POST = {'/auth/logout', '/auth/password', '/auth/sessions/revoke'}


def external_read(path, qs):
    """Match the existing include_vt semantics conservatively."""
    if path == '/misp/search':
        return True
    if path in ('/ips', '/domain-analysis'):
        default = '1' if path == '/domain-analysis' else '0'
        return qs.get('include_vt', [default])[0] != '0'
    return False


def allowed(role, method, path, qs=None, body=None):
    """Field-sensitive authorization, independent of user-supplied IDs."""
    if role not in ('admin', 'operator', 'viewer'):
        return False
    qs = qs or {}
    if method == 'GET' and path in PAGES | SELF_GET:
        return True
    if method == 'POST' and path in SELF_POST:
        return True
    if method == 'GET' and path == '/history-search':
        return all(allowed(role, method, source, qs) for source in ('/results', '/history'))
    if method == 'GET' and path in READ:
        return role != 'viewer' or not external_read(path, qs)
    if method == 'GET' and path in ('/delivery-health', '/delivery-diagnostics'):
        return role in ('admin', 'operator')
    if path == '/domain-precheck/vt-jobs' and method == 'POST':
        return role in ('admin', 'operator')
    if method == 'GET' and re.fullmatch(r'/domain-precheck/vt-jobs/[a-f0-9]{32}', path):
        return role in ('admin', 'operator')
    if method == 'POST' and re.fullmatch(r'/domain-precheck/vt-jobs/[a-f0-9]{32}/cancel', path):
        return role in ('admin', 'operator')
    if method == 'GET' and (path == '/ai/status' or re.fullmatch(r'/ai/jobs/[a-f0-9]{32}', path)):
        return role in ('admin', 'operator')
    if method == 'POST' and re.fullmatch(r'/ai/jobs/[a-f0-9]{32}/cancel', path):
        return role in ('admin', 'operator')
    if method == 'POST' and path == '/ai/jobs':
        return role == 'admin' or (role == 'operator' and isinstance(body, dict)
                                  and body.get('kind') in ('delivery', 'relationship_pair'))
    if re.fullmatch(r'/ip-relationship-jobs/[a-f0-9]{32}', path) and method == 'GET':
        return role in ('admin', 'operator')
    if re.fullmatch(r'/ip-relationship-jobs/[a-f0-9]{32}/cancel', path) and method == 'POST':
        return role in ('admin', 'operator')
    if method == 'POST' and path == '/config':
        return role == 'admin' or (role == 'operator' and isinstance(body, dict)
                                  and set(body) <= {'domains', 'revision'} and 'domains' in body)
    if method == 'POST' and path in OPERATE or method == 'GET' and path == '/misp/search':
        return role in ('admin', 'operator')
    if role != 'admin':
        return False
    if path == '/ai/settings' and method in ('GET', 'POST'):
        return True
    if path in ('/settings', '/settings.html', '/accounts.html') and method == 'GET':
        return True
    if path in ('/settings', '/teams/test', '/delivery-resend/preview', '/delivery-resend') and method == 'POST':
        return True
    if path == '/decoders/custom' and method in ('POST', 'PUT', 'DELETE'):
        return True
    if path == '/decoders/custom/preview' and method == 'POST':
        return True
    if path in ('/admin/users', '/admin/audit') and method == 'GET':
        return True
    if path in ('/admin/users', '/admin/audit/export') and method == 'POST':
        return True
    return method == 'POST' and bool(re.fullmatch(r'/admin/users/[a-zA-Z0-9-]+/(update|reset|revoke)', path))
