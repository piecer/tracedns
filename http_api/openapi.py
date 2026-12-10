"""OpenAPI contract generated from the actual versioned mount registry.

Flexible legacy observation/analysis payloads deliberately allow extra fields.
This is documentation, not a second validation or authorization implementation.
"""
import copy

from decoder_registry import MAX_CUSTOM_DECODERS
from http_api.rest import PATTERNS, PREFIX, ROUTES
from http_api.local_ai_schema import (
    REQUEST_SCHEMA as AI_REQUEST, EMPTY_SCHEMA as AI_EMPTY, STATUS_SCHEMA as AI_STATUS,
    JOB_SCHEMA as AI_JOB, CANCEL_SCHEMA as AI_CANCEL, ERROR_SCHEMA as AI_ERROR,
)
from http_api.ai_settings_schema import (
    REQUEST_SCHEMA as AI_SETTINGS_REQUEST, GET_SCHEMA as AI_SETTINGS_GET,
    POST_SCHEMA as AI_SETTINGS_POST, ERROR_SCHEMA as AI_SETTINGS_ERROR,
)
from http_api.delivery_health import HEALTH_SCHEMA, PROGRESS_SCHEMA
from http_api.delivery_diagnostics import DIAGNOSTICS_SCHEMA
from http_api.teams_test import REQUEST_SCHEMA as TEAMS_TEST_REQUEST, RESULT_SCHEMA as TEAMS_TEST_RESULT
from http_api.delivery_resend import (
    PATHS as RESEND_PATHS, PREVIEW_REQUEST_SCHEMA, PREVIEW_RESULT_SCHEMA,
    CONFIRM_REQUEST_SCHEMA, CONFIRM_RESULT_SCHEMA,
)

STRING = {'type': 'string'}
INTEGER = {'type': 'integer'}
BOOLEAN = {'type': 'boolean'}
OBJECT = {'type': 'object', 'additionalProperties': True}
STRINGS = {'type': 'array', 'items': STRING}
REVISION = {'type': 'integer', 'minimum': 0, 'description': 'Revision of the loaded /config, /settings or /decoders snapshot; one global CAS. Missing, boolean, noninteger or stale => 409.'}
DECODER_OPTIONS = {
    'description': 'New/changed ENS/SNS decoder options are method-specific closed objects (or JSON-object text; '
                   'null/blank means defaults). Unknown fields and malformed values reject before persistence '
                   'or precheck lookup. Unchanged saved target identity/method/raw options may retain opaque '
                   'legacy JSON. This state-dependent exception is not expressible as a fresh-input schema. '
                   'See docs/API.md; the runtime validator is authoritative.',
}
DECODER_STEPS = {'type': 'array', 'minItems': 1, 'maxItems': 12, 'items': OBJECT,
                 'description': 'New/changed definitions and every preview enforce op-specific fields/types/values '
                                'and a 2000-character aggregate bound. Unchanged saved name/kind/steps retain '
                                'legacy opaque fields subject to historical safety bounds and compilation.'}
DHT_OPTIONS = {
    'type': 'object', 'additionalProperties': False,
    'description': 'Bounded read-only IPv4 BEP44 lookup; only get/find_node, no publication or C2 contact.',
    'properties': {
        'duration': {'type': 'number', 'minimum': 0.05, 'maximum': 60, 'default': 30},
        'max_queries': {'type': 'integer', 'minimum': 1, 'maximum': 128, 'default': 128},
        'timeout': {'type': 'number', 'minimum': 0.02, 'maximum': 5, 'default': 2.5},
        'rate': {'type': 'number', 'minimum': 0.1, 'maximum': 5, 'default': 4},
        'concurrency': {'type': 'integer', 'minimum': 1, 'maximum': 4, 'default': 4},
        'max_nodes': {'type': 'integer', 'minimum': 1, 'maximum': 512, 'default': 512},
        'bootstraps': {'type': 'array', 'minItems': 1, 'maxItems': 8,
                       'items': {'type': 'string', 'maxLength': 260},
                       'description': 'Public bootstrap host:port; no URLs, private or noncanonical IPv4 literals.'},
    },
}
DOMAIN = {
    'type': 'object', 'required': ['name'], 'additionalProperties': True,
    'properties': {
        'name': STRING, 'type': {'type': 'string', 'description': 'DNS record type (A, AAAA, TXT, MX, CNAME, NS, SOA, SRV, CAA, etc.), ENS, SNS, DHT or RPC. DHT/RPC name is a display label.'},
        **{name: STRING for name in ('txt_decode', 'a_decode', 'a_xor_key', 'ens_text_key', 'ens_decode',
                                    'ens_node', 'ens_resolver', 'ens_xor_byte', 'sns_decode')},
        'ens_options': DECODER_OPTIONS, 'sns_options': DECODER_OPTIONS,
        'dht_public_key': {'type': 'string', 'pattern': '^[0-9A-Fa-f]{64}$',
                           'description': 'Unsalted BEP44 Ed25519 public key, not a credential. Required for DHT.'},
        'dht_options': DHT_OPTIONS,
        'rpc_profile': {'type': 'string', 'enum': ['polygon_aes_gcm_v1'], 'default': 'polygon_aes_gcm_v1',
                        'description': 'Read-only fixed Polygon eth_call profile with AES-128-GCM authentication. Built-in public providers; no arbitrary URLs or C2 contact.'},
    },
    'allOf': [{'if': {'properties': {'type': {'const': 'DHT'}}, 'required': ['type']},
               'then': {'required': ['dht_public_key']}}],
}
DOMAINS = {'type': 'array', 'items': {'oneOf': [STRING, DOMAIN]},
           'description': 'Complete desired list, not an append. Keep all existing target identities/options. Removal purges history.'}
IP_INPUT = {'oneOf': [STRING, STRINGS], 'description': 'IP list or comma/whitespace-separated text.'}


def obj(properties, required=()):
    result = {'type': 'object', 'properties': properties, 'additionalProperties': True}
    if required:
        result['required'] = list(required)
    return result


AUDIT_FILTERS = {
    **{key: STRING for key in ('user_id', 'action', 'outcome', 'target')},
    'since': {'type': 'number', 'description': 'UTC epoch seconds'},
    'until': {'type': 'number', 'description': 'UTC epoch seconds'},
    'limit': {'type': 'integer', 'minimum': 1, 'maximum': 1000, 'default': 50},
    'offset': {'type': 'integer', 'minimum': 0, 'maximum': 10000000, 'default': 0},
}
RELATIONSHIP = obj({
    'ips': IP_INPUT, 'include_vt': {'type': 'boolean', 'default': True},
    'lookback_days': {'type': 'integer', 'minimum': 0, 'maximum': 365, 'default': 30},

    'vt_budget': {'type': 'integer', 'minimum': 0, 'maximum': 5000, 'default': 2000},
    'vt_workers': {'type': 'integer', 'minimum': 1, 'maximum': 32, 'default': 8},
    'top_pairs': {'type': 'integer', 'minimum': 1, 'maximum': 5000, 'default': 200},
    'min_score': {'type': 'integer', 'minimum': 0, 'maximum': 100, 'default': 40},
    'max_neighbors_per_ip': INTEGER, 'candidate_limit': INTEGER,
    'candidate_work_limit': INTEGER, 'bucket_max': INTEGER,
    'pair_gate_enabled': BOOLEAN, 'pair_gate_strong_min': INTEGER,
    'pair_gate_mid_min': INTEGER, 'pair_gate_fallback_score': INTEGER,
    'bucket_overflow_mode': {'enum': ['truncate', 'skip'], 'default': 'truncate'},
}, ('ips',))
CONFIG = obj({
    'revision': REVISION, 'domains': DOMAINS, 'servers': {'type': 'array', 'items': STRING, 'maxItems': 64},
    'interval': {'type': 'integer', 'minimum': 1, 'maximum': 86400},
    'max_workers': {'type': 'integer', 'minimum': 1, 'maximum': 64},
    'ens_rpc_url': {'type': 'string', 'writeOnly': True}, 'DEFAULT_SNS_PROXY_HOSTS': STRINGS,
    'clear_fields': {'type': 'array', 'items': {'enum': ['ens_rpc_url', 'DEFAULT_SNS_PROXY_HOSTS']}},
    'custom_decoders': {'type': 'array', 'items': OBJECT, 'maxItems': MAX_CUSTOM_DECODERS},
    'custom_a_decoders': {'type': 'array', 'items': OBJECT, 'maxItems': MAX_CUSTOM_DECODERS},
}, ('revision',))
DECODER = obj({'revision': REVISION, 'name': STRING, 'decoder_type': {'enum': ['TXT', 'A'], 'default': 'TXT'},
               'steps': DECODER_STEPS}, ('revision', 'name', 'steps'))
BODIES = {
    '/ai/settings': AI_SETTINGS_REQUEST,
    '/ai/jobs': AI_REQUEST,
    '/ai/jobs/{job_id}/cancel': AI_EMPTY,
    '/delivery-resend/preview': PREVIEW_REQUEST_SCHEMA,
    '/delivery-resend': CONFIRM_REQUEST_SCHEMA,
    '/teams/test': TEAMS_TEST_REQUEST,
    '/auth/login': obj({'username': STRING, 'password': {'type': 'string', 'writeOnly': True}}, ('username', 'password')),
    '/auth/logout': obj({}),
    '/auth/password': obj({key: {'type': 'string', 'writeOnly': True} for key in ('current_password', 'new_password')},
                          ('current_password', 'new_password')),
    '/auth/sessions/revoke': obj({'session_id': STRING}),
    '/config': CONFIG,
    '/settings': obj({'revision': REVISION, 'alerts': OBJECT, 'clear_fields': STRINGS}, ('revision', 'alerts')),
    '/resolve': obj({'domains': {**DOMAINS, 'maxItems': 64}, 'domain': STRING,
                     'servers': {'type': 'array', 'items': STRING, 'maxItems': 64,
                                 'description': 'Configured DNS resolver subset. DHT/RPC use their logical provider independently; ENS/SNS require chain providers. These targets may use an empty DNS subset; DNS targets require a configured resolver.'}}),
    '/ip': obj({'ip': STRING}, ('ip',)),
    '/analyze': obj({'domain': STRING, 'txt': STRING, 'sample': STRING}, ('domain',)),
    '/domain-precheck': obj({**{k: v for k, v in DOMAIN['properties'].items() if k != 'name'}, 'domain': STRING,
                             'type': {'enum': ['AUTO', 'A', 'TXT', 'ENS', 'SNS', 'DHT', 'RPC'], 'default': 'AUTO'},
                             'servers': {'oneOf': [STRING, STRINGS]},
                             'ens_rpc_url': {'type': 'string', 'writeOnly': True},
                             'include_vt': {'type': 'boolean', 'default': True}, 'analyze_decoders': BOOLEAN,
                             'vt_mode': {'enum': ['inline', 'prepare'], 'default': 'inline',
                                         'description': 'prepare returns DNS/decoder facts plus a bounded full-IP VT plan without VT calls or job admission.'},
                             'decoder_top_n': INTEGER, 'vt_lookup_budget': INTEGER, 'vt_workers': INTEGER}, ('domain',)),
    '/domain-precheck/vt-jobs': obj({'ips': {'type': 'array', 'items': {'type': 'string', 'format': 'ipv4', 'maxLength': 15}, 'maxItems': 5000},
                                    'budget': {'type': 'integer', 'minimum': 0, 'maximum': 5000},
                                    'workers': {'type': 'integer', 'minimum': 1, 'maximum': 32}}, ('ips', 'budget', 'workers')),
    '/domain-precheck/vt-jobs/{job_id}/cancel': obj({}),
    '/ip-list-analysis': obj({'ips': IP_INPUT, 'attributes': {'type': 'array', 'items': OBJECT},
                              'include_vt': {'type': 'boolean', 'default': True},
                              'row_limit': INTEGER, 'vt_lookup_budget': INTEGER, 'vt_workers': INTEGER}),
    '/ip-relationship-analysis': RELATIONSHIP,
    '/ip-relationship-jobs': obj({**RELATIONSHIP['properties'], 'misp_event_id': {'oneOf': [STRING, INTEGER]}}, ('ips',)),
    '/ip-relationship-jobs/{job_id}/cancel': obj({}),
    '/decoders/custom': DECODER,
    '/decoders/custom/preview': obj({'steps': {**DECODER_STEPS,
                                              'description': 'Always fresh strict op-specific admission; no saved-definition exception. <=12 steps and <=2000 aggregate value characters.'}, 'sample': STRING,
                                    'decoder_type': {'enum': ['TXT', 'A'], 'default': 'TXT'}}, ('steps',)),
    '/misp/search': obj({'value': STRING}, ('value',)),
    '/misp/event-ips': obj({'event_id': {'oneOf': [INTEGER, STRING], 'description': 'Omitted: configured alerts.push_event_id.'}}),
    '/admin/users': obj({'username': STRING, 'password': {'type': 'string', 'writeOnly': True},
                         'role': {'enum': ['admin', 'operator', 'viewer'], 'default': 'viewer'}}, ('username', 'password')),
    '/admin/users/{user_id}/update': obj({'role': {'enum': ['admin', 'operator', 'viewer']}, 'active': BOOLEAN}),
    '/admin/users/{user_id}/reset': obj({'password': {'type': 'string', 'writeOnly': True}}, ('password',)),
    '/admin/users/{user_id}/revoke': obj({}),
    '/admin/audit/export': obj(AUDIT_FILTERS),
}
BODIES['/resolve']['anyOf'] = [{'required': ['domains']}, {'required': ['domain']}]
BODIES['/analyze']['anyOf'] = [{'required': ['txt']}, {'required': ['sample']}]
for _path in ('/domain-precheck/vt-jobs', '/domain-precheck/vt-jobs/{job_id}/cancel'):
    BODIES[_path]['additionalProperties'] = False
QUERIES = {
    '/results': {'aggregate': {'type': 'boolean', 'default': False}, 'include_raw': BOOLEAN},
    '/history': {'domain': STRING}, '/ip': {'ip': STRING},
    '/ips': {'since': {'type': 'integer', 'description': 'Relative age in seconds, NOT an epoch timestamp.'},
             'offset': {'type': 'integer', 'minimum': 0, 'maximum': 10000000, 'default': 0},
             'limit': {'type': 'integer', 'minimum': 1, 'maximum': 5000, 'default': 500},
             'include_vt': {'enum': ['0', '1'], 'default': '0'},
             'vt_budget': INTEGER, 'vt_workers': INTEGER,
             'vt_mode': {'enum': ['sync', 'background'], 'default': 'sync',
                         'description': 'background returns published reports and bounded enrichment admission status without waiting for VT.'}},
    '/domain-analysis': {'include_vt': {'enum': ['0', '1'], 'default': '1'},
                         'vt_mode': {'enum': ['sync', 'background'], 'default': 'sync'},
                         'vt_budget': {'type': 'integer', 'minimum': 0, 'maximum': 5000, 'default': 200}},
    '/ip-relationship-jobs/{job_id}': {'result': {'enum': ['0', '1'], 'default': '0'}},
    '/misp/search': {'value': STRING},
    '/auth/activity': AUDIT_FILTERS, '/admin/audit': AUDIT_FILTERS,
}
PREPARED_PATHS = ('/results', '/ips', '/domain-analysis')
for _path in PREPARED_PATHS:
    QUERIES[_path].update({
        'read_mode': {'enum': ['sync', 'background'], 'default': 'sync',
                      'description': 'background reads prepared snapshots; 202 is not empty success. See docs/API.md.'},
        'if_version': {'type': 'string', 'description': 'Opaque view_version for this exact query; unchanged responses omit row data.'},
        'q': {'type': 'string', 'maxLength': 253, 'description': 'Prepared results/domain name substring filter.'},
    })
    QUERIES[_path].setdefault('offset', {'type': 'integer', 'minimum': 0, 'maximum': 10000000, 'default': 0})
    QUERIES[_path].setdefault('limit', {'type': 'integer', 'minimum': 1, 'maximum': 200, 'default': 100})
QUERIES['/ips']['valid_only'] = {'type': 'boolean', 'default': False, 'description': 'Filter before prepared pagination.'}
QUERIES['/ips']['limit']['description'] = 'Legacy: max 5000/default 500. Prepared: max 200/default 100, further reduced by byte budget.'
DESCRIPTIONS = {
    '/ai/settings': 'Admin-only provider settings, including disabled startup. GET is secret-free; POST uses the '
                    'global revision CAS and a closed nonempty settings patch. Missing/malformed revision is 400; '
                    'stale revision is 409. Bearer key is write-only outbound provider authentication, not web login. '
                    'Omitted/blank key keeps the same destination binding; changed provider/base URL/endpoint policy '
                    'requires explicit replacement or clear_fields. Native Ollama and OpenAI-compatible profiles '
                    'have distinct fields; URL/key/candidate semantics are additionally checked at runtime. '
                    'Save performs no discovery or inference. Applied/ready is local configuration, not provider '
                    'connectivity. Existing calls retain physical ownership; stale results are fenced and quarantine '
                    'is never cleared. A committed-but-unapplied receipt reports warnings; unknown audit/transport '
                    'outcomes require explicit GET reconciliation, never automatic POST retry. The success receipt '
                    'waits for completion audit. Legacy /ai/settings has matching GET/POST behavior; no PATCH.',
    '/ai/status': 'Admin/operator-only startup configuration/capacity, no model request. No session touch. active_job identifies only this user AND session, never another session even for admins. Disabled by default.',
    '/ai/jobs': 'Explicit local assistance; decoder_suggest is admin-only, relationship_pair/delivery admin or operator. Closed16KiB request; no endpoint/model/prompt overrides. One physical worker/two queued/one unfinished per user.120-second original deadline; no automatic retry. Pair must select an authorized completed submission-stamped non-MISP source. Decoder validation inputs never reach generation. 202 is admission, not completion. Original facts and decisions never change.',
    '/ai/jobs/{job_id}': 'Originating user AND session only, including administrators. No session touch. In-memory job/result can expire or be revoked. Result usable only when completed and audit_status=success; pending audit is not accepted success. Complete envelope<=32KiB. Terminal retention600s/32 records/1MiB aggregate. Source ownership and configured-secret publication are rechecked.',
    '/ai/jobs/{job_id}/cancel': 'Explicit publication cancellation. Queued cancellation can be confirmed; running cancellation drains the native request and remains pending until physical settlement. Unknown provider settlement blocks new inference durably across restart. This endpoint never stops, unloads or kills the provider; no auto cancellation on browser navigation.',
    '/delivery-resend/preview': 'Admin-only preview of current saved managed IPs for one saved target and selected Teams/MISP channels. Unique JSON keys; body <=4096 bytes. No live lookup or provider calls. Last-good data is not proof of freshness/reachability. Ready creates an actor-bound 300-second in-memory intent (capacity 128), not delivery. Over 256 IPs or the configured unit budget is refused, never truncated. See docs/DELIVERY_RESEND.md.',
    '/delivery-resend': 'Admin-only explicit confirmation of exactly the actor-bound preview token. Revalidates configuration, source and destination bindings before atomic durable admission of all channels. Queued is not provider ACK or human receipt. Same actor/token yields already_queued without new work. 30-second per-target cooldown, bounded durable markers (256, 24-hour retention). Pending/blocked work is not reset. No history deletion, automatic retry or arbitrary destinations. Unknown or transport failure must not be interpreted as no commit. See docs/DELIVERY_RESEND.md.',
    '/teams/test': 'Admin-only explicit real Teams test using saved, applied settings at the supplied revision; no draft credentials or message. One in-flight request and a 30-second cooldown after an admitted send. No queued alert replay, ledger/diagnostic-history change, or automatic retry. Accepted means provider acceptance, not human receipt. Timeout/transport failure can mean unknown delivery. See docs/TEAMS_TEST.md.',
    '/delivery-diagnostics': 'Admin/operator-only cached diagnostics (version 1), at most 32768 bytes. No ledger or provider reads. Recent failures retain at most ten terminal failure groups, not cumulative counts; items is each group size. Details may be unknown. Observed response bytes and attribute counts are lower bounds on truncated reads. storage_error is the latest volatile process incident, not necessarily active. Failed items are not automatically replayed. 503 means missing or invalid cache.',
    '/delivery-health': 'Admin/operator-only cached local delivery health, at most 4096 bytes. Observation policy is continue. A 200 response may describe degraded storage, missed notifications or incomplete accounting; it is not a delivery ACK. No provider requests. 503 means the health owner is absent or its cache is invalid. missed_total counts durable destination-item obligations never admitted; missed_unpersisted is the known volatile increment. Incomplete accounting is a lower bound, not zero loss.',
    '/': 'Discover the versioned API. No process start/stop or arbitrary shell execution API is provided.',
    '/openapi.json': 'Read this OpenAPI document. Requires an authenticated account.',
    '/config': 'Read or merge configuration. Writes require revision. domains replaces the entire list; removed targets/history are purged. Operator writes may contain ONLY domains and revision. PATCH and POST are equivalent (not JSON Patch).',
    '/settings': 'Admin-only alert/integration settings. GET returns settings.alerts and revision. Writes merge alerts. Secret values are blank on reads, configured flags indicate presence; blank writes preserve secrets, clear_fields explicitly removes them.',
    '/results': 'Read current results/results_agg/domain_meta. aggregate=1 omits raw results unless include_raw=1. Observed values are not a maliciousness verdict.',
    '/domains': 'Read domains with resolving/last_ts/samples and NXDOMAIN state. resolving is a historical observation hint, not a current health guarantee.',
    '/history': 'Read history for an exact storage-name domain. Preserve bracketed ENS/SNS identities; URL-encode query values.',
    '/ips': 'Read paginated stored IP rows (ips,ips_total_count,ips_displayed_count,ips_offset,ips_limit,ips_truncated). include_vt=1 performs external enrichment, needs operator/admin and CSRF.',
    '/ip': 'GET: read IP-related history/current observations. POST: search only current observations (matches).',
    '/domain-analysis': 'Read grouped domain analysis. DEFAULT include_vt=1 causes external lookups. Use include_vt=0 for stored-only viewer-safe reads.',
    '/resolve': 'Queue force-resolve for configured targets/servers only. Supply domains OR domain (A shorthand). 200 requested=true means accepted, NOT completed. Correlate job_id with /auth/activity action=force.resolve and target=job_id (outcome=completed or failure), then read /results and /history. May trigger configured alerts/MISP writes.',
    '/analyze': 'Analyze supplied TXT locally with built-in decoders. Requires domain and txt (or sample); no DNS lookup.',
    '/domain-precheck': 'Run DNS/ENS/SNS/DHT/RPC queries before registration; does not add a monitoring target. DHT/RPC disable VT and decoder sweeps; RPC reads a fixed Polygon AES-GCM C2 profile without contacting C2. Other types DEFAULT include_vt=true; prefer false unless external sharing is authorized. AUTO queries TXT+A. Inspect by_server errors/can_add; HTTP 200 and can_add do not prove a successful lookup. vt_lookup_budget only bounds decoder-candidate sweep, not initial selected-IP enrichment.',
    '/domain-precheck/vt-jobs': 'Operator/admin explicit optional VT enrichment. Closed 128 KiB request, at most 5000 raw IPv4 tokens. Nonglobal addresses are skipped; one deduplicated budget covers selected and candidate IPs. 202 is admission, not completion. Four shared workers/eight retained jobs; requested workers are capped by the shared pool. Logical deadline at most 20 seconds; late physical callbacks remain accounted. Fixed cooldown, no within-job retry. No DNS re-query or automatic registration.',
    '/domain-precheck/vt-jobs/{job_id}': 'Originating user AND session only, including administrators. Read bounded VT progress/results without admitting more work. completed/partial/cancelled are terminal. pending counts unresolved coverage, not necessarily queued work; running counts actual physical custody. Retired records expire after 120 seconds and may be evicted earlier for capacity. Retained result limit 1 MiB/job and 4 MiB aggregate. Missing/expired/foreign job is 404, never empty success.',
    '/domain-precheck/vt-jobs/{job_id}/cancel': 'Originating user AND session only. Stop queued dispatch/publication, not native provider execution. cancellation_complete is false while callbacks drain. A terminal result is not changed by a later cancel. No automatic retry.',
    '/ip-list-analysis': 'Analyze IP inputs or MISP-style attributes. DEFAULT include_vt=true. Returns rows and counts; enrichment may be partial.',
    '/ip-relationship-analysis': 'Synchronous relationship analysis; prefer async jobs. IP input limits: 20000 tokens, 10000 unique valid IPs. Set include_vt=false for no VT lookup.',
    '/ip-relationship-jobs': 'Create asynchronous relationship analysis. 202 is acceptance, not completion. Poll job_id. misp_event_id fetches external MISP context even if include_vt=false.',
    '/ip-relationship-jobs/{job_id}': 'Poll own job (admin may inspect any). result=1 includes result when completed. States: queued,running,completed,failed,cancelled. Jobs/results are in-memory and can expire/be evicted or disappear on restart; 404 is not success.',
    '/ip-relationship-jobs/{job_id}/cancel': 'Request cancellation of own job. Running work may not stop immediately; read back status. Do not infer cancellation from HTTP success alone.',
    '/decoders': 'Read a consistent decoder catalog with built-in names, custom definitions, and the global configuration revision.',
    '/decoders/custom': 'GET returns DSL capabilities, not the catalog. Admin POST creates (name conflicts fail), PUT upserts, DELETE removes by name/decoder_type. All mutations require the revision of the loaded catalog, sharing config/settings CAS. Referenced decoder deletion fails 400. Validate and compile before atomic file replace; failure leaves the previous definition callable. Success acknowledges the committed revision and catalog, plus sanitized post-commit warnings. Do not automatically retry 409 or reinterpret warnings as rollback.',
    '/decoders/custom/preview': 'Admin-only local preview of constrained decoder DSL, not arbitrary Python. Inspect decoded_count and error as well as HTTP status.',
    '/misp/search': 'External MISP lookup by value; requires operator/admin and CSRF even on GET.',
    '/misp/event-ips': 'Fetch IPs and context for a MISP event ID. External read; no implicit event write.',
    '/auth/csrf': 'Unauthenticated: creates td_pre cookie and CSRF for login. Authenticated: returns session CSRF. Keep cookies; tokens are not API keys.',
    '/auth/login': 'First GET /auth/csrf, retain td_pre cookie, then send Origin and X-CSRF-Token. Returns user,csrf_token and sets td_session cookie. No Bearer/API-key authentication.',
    '/auth/me': 'Read user, csrf_token and audit_available. must_change_password restricts work until password change and re-login.',
    '/auth/logout': 'Revoke current session and expire its cookie.',
    '/auth/password': 'Change own password; revokes all sessions. Re-login before further operations.',
    '/auth/activity': 'Read own audit events,total,limit,offset. Any supplied user_id is overridden with authenticated identity.',
    '/auth/sessions': 'List own session metadata, never raw session tokens.',
    '/auth/sessions/revoke': 'Revoke one session_id, or ALL own sessions if omitted. Re-login when current session is revoked.',
    '/admin/users': 'Admin list/create accounts. Created accounts require password change before use.',
    '/admin/users/{user_id}/update': 'Admin change role/active; only these fields permitted. Protects last active administrator.',
    '/admin/users/{user_id}/reset': 'Admin reset password and revoke sessions; user must change password.',
    '/admin/users/{user_id}/revoke': 'Admin revoke all sessions belonging to user_id.',
    '/admin/audit': 'Admin read bounded audit pages. Timestamps and since/until are UTC epoch seconds.',
    '/admin/audit/export': 'Admin export ONE bounded JSONL page; X-Total-Count and X-Next-Offset allow continuation. Not a JSON object.',
}


USER = obj({'id': STRING, 'username': STRING, 'role': {'enum': ['admin', 'operator', 'viewer']},
            'active': BOOLEAN, 'must_change_password': BOOLEAN}, ('id', 'username', 'role'))
CONFIG_READ = obj({'revision': REVISION, 'domains': DOMAINS, 'domain_metadata': OBJECT,
                   'servers': STRINGS, 'interval': INTEGER, 'max_workers': INTEGER, 'configured': OBJECT},
                  ('revision', 'domains', 'servers'))
JOB = obj({'job_id': STRING, 'status': {'enum': ['queued', 'running', 'completed', 'failed', 'cancelled']},
           'created_at': {'type': 'number'}, 'done_at': {'type': ['number', 'null']},
           'status_code': {'type': ['integer', 'null']}, 'error': {'type': ['string', 'null']},
           'audit_status': STRING, 'result': {'type': ['object', 'null']}}, ('job_id', 'status'))
DECODER_CATALOG = obj({
    'revision': REVISION, 'decoders': STRINGS, 'a_decoders': STRINGS, 'ens_decoders': STRINGS,
    **{key: {'type': 'array', 'items': OBJECT} for key in ('custom', 'custom_a', 'custom_all')},
}, ('revision', 'decoders', 'a_decoders', 'ens_decoders', 'custom', 'custom_a', 'custom_all'))
WARNINGS = {'type': 'array', 'items': STRING, 'description': 'Sanitized post-commit application/cleanup warnings. The revision is committed; these are not rollback or retry instructions.'}
READ_RESPONSES = {
    '/ai/settings': AI_SETTINGS_GET,
    '/ai/status': AI_STATUS,
    '/ai/jobs/{job_id}': AI_JOB,
    '/delivery-health': HEALTH_SCHEMA,
    '/delivery-diagnostics': DIAGNOSTICS_SCHEMA,
    '/decoders': DECODER_CATALOG,
    '/auth/csrf': obj({'csrf_token': STRING}, ('csrf_token',)),
    '/auth/me': obj({'user': USER, 'csrf_token': STRING, 'audit_available': BOOLEAN}, ('user', 'csrf_token')),
    '/auth/sessions': obj({'sessions': {'type': 'array', 'items': OBJECT}}, ('sessions',)),
    '/config': CONFIG_READ,
    '/settings': obj({'settings': obj({'alerts': OBJECT}, ('alerts',)), 'revision': REVISION}, ('settings', 'revision')),
    '/results': obj({'results': OBJECT, 'results_agg': OBJECT, 'domain_meta': OBJECT}, ('results_agg', 'domain_meta')),
    '/domains': obj({'domains': {'type': 'array', 'items': OBJECT}}, ('domains',)),
    '/history': obj({'domain': STRING, 'history': OBJECT}, ('domain', 'history')),
    '/ips': obj({'ips': {'type': 'array', 'items': OBJECT},
                 **{key: INTEGER for key in ('ips_total_count', 'ips_displayed_count', 'ips_offset', 'ips_limit')},
                 'ips_truncated': BOOLEAN, 'include_vt': BOOLEAN},
                ('ips', 'ips_total_count', 'ips_displayed_count', 'ips_offset', 'ips_limit', 'ips_truncated')),
    '/ip': obj({'ip': STRING, 'matches': {'type': 'array', 'items': OBJECT}}, ('ip', 'matches')),
    '/ip-relationship-jobs/{job_id}': JOB,
    '/admin/users': obj({'users': {'type': 'array', 'items': USER}}, ('users',)),
    **{path: obj({'events': {'type': 'array', 'items': OBJECT}, 'total': INTEGER,
                  'limit': INTEGER, 'offset': INTEGER}, ('events', 'total', 'limit', 'offset'))
       for path in ('/auth/activity', '/admin/audit')},
}
WRITE_RESPONSES = {
    '/ai/settings': AI_SETTINGS_POST,
    '/ai/jobs': AI_JOB,
    '/ai/jobs/{job_id}/cancel': AI_CANCEL,
    '/delivery-resend/preview': PREVIEW_RESULT_SCHEMA,
    '/delivery-resend': CONFIRM_RESULT_SCHEMA,
    '/teams/test': TEAMS_TEST_RESULT,
    '/auth/login': obj({'user': USER, 'csrf_token': STRING}, ('user', 'csrf_token')),
    '/config': obj({'status': STRING, 'revision': REVISION, 'config': OBJECT, 'warnings': WARNINGS}, ('status', 'revision', 'config', 'warnings')),
    '/settings': obj({'status': STRING, 'revision': REVISION, 'alerts': OBJECT, 'warnings': WARNINGS}, ('status', 'revision', 'alerts', 'warnings')),
    '/decoders/custom': obj({'status': STRING, 'revision': REVISION, 'catalog': DECODER_CATALOG,
                            'warnings': WARNINGS, 'decoder_type': {'enum': ['TXT', 'A']},
                            **{key: STRING for key in ('registered', 'updated', 'removed')}},
                           ('status', 'revision', 'catalog', 'warnings', 'decoder_type')),
    '/resolve': obj({'status': STRING, 'requested': BOOLEAN, 'job_id': STRING}, ('status', 'requested', 'job_id')),
    '/ip-relationship-jobs': obj({'status': {'const': 'queued'}, 'job_id': STRING}, ('status', 'job_id')),
    '/admin/users': obj({'user': USER}, ('user',)),
}


def _vt_object(properties, required=None):
    return {**obj(properties, tuple(properties) if required is None else required), 'additionalProperties': False}


VT_REPORT = _vt_object({
    **{name: {'type': 'integer', 'minimum': 0, 'maximum': 2**63 - 1}
       for name in ('malicious', 'suspicious', 'harmless', 'undetected', 'last_analysis_date', 'asn')},
    'as_owner': {'type': 'string', 'maxLength': 256}, 'country': {'type': 'string', 'maxLength': 8},
}, ('malicious', 'suspicious'))
VT_JOB = _vt_object({
    'job_id': {'type': 'string', 'pattern': '^[a-f0-9]{32}$'},
    'status': {'enum': ['queued', 'running', 'completed', 'partial', 'cancelled']},
    'reason': {'enum': [None, 'budget', 'ineligible', 'unavailable', 'timeout', 'result_limit', 'cancelled', 'shutdown']},
    'remaining_ms': {'type': 'integer', 'minimum': 0, 'maximum': 20000},
    'counts': _vt_object({name: {'type': 'integer', 'minimum': 0, 'maximum': 5000} for name in
                         ('requested', 'eligible', 'budget', 'selected', 'attempted', 'completed',
                          'pending', 'failed', 'omitted', 'skipped', 'running')}),
    'reports': {'type': 'object', 'maxProperties': 5000, 'additionalProperties': VT_REPORT},
    'errors': _vt_object({name: {'type': 'integer', 'minimum': 0, 'maximum': 5000} for name in
                         ('disabled', 'timeout', 'rate_limited', 'unauthorized', 'not_found', 'upstream_error',
                          'invalid_response', 'response_too_large', 'cache_busy', 'unavailable')}, ()),
    'timings': _vt_object({name: {'type': 'number', 'minimum': 0, 'maximum': 1_000_000_000} for name in
                          ('elapsed_ms', 'lookup_ms', 'cache_wait_ms', 'inflight_wait_ms', 'flush_ms')}),
    'cancellation_requested': BOOLEAN, 'cancellation_complete': BOOLEAN,
})
READ_RESPONSES['/domain-precheck/vt-jobs/{job_id}'] = VT_JOB
WRITE_RESPONSES['/domain-precheck/vt-jobs'] = VT_JOB
WRITE_RESPONSES['/domain-precheck/vt-jobs/{job_id}/cancel'] = VT_JOB
DESCRIPTIONS['/domain-precheck'] += (' This is the legacy inline contract. vt_mode=prepare instead returns '
    'DNS/decoder facts, fixed phase timings and a bounded vt_plan without calling VT or creating a job. '
    'Explicitly submit plan.ips to /domain-precheck/vt-jobs for one shared selected/candidate budget; '
    'its polling never repeats DNS. Plan overflow is unavailable/plan_limit, not a clean VT result.')


def roles(path, method):
    if path == '/ai/settings':
        return ['admin']
    if path.startswith(('/ai/', '/domain-precheck/vt-jobs')):
        return ['operator', 'admin']
    if path.startswith('/admin/') or path in RESEND_PATHS or path in ('/settings', '/teams/test') or (path.startswith('/decoders/custom') and method != 'GET'):
        return ['admin']
    if path.startswith('/auth/') or path in ('/', '/openapi.json'):
        return ['viewer', 'operator', 'admin']
    if method != 'GET' or path in ('/delivery-health', '/delivery-diagnostics') or path.startswith(('/ip-relationship-', '/misp/')):
        return ['operator', 'admin']
    return ['viewer', 'operator', 'admin']


def openapi_document():
    """Build a fresh document so per-response redaction cannot alter later calls."""
    paths = {}
    for path, methods in ROUTES.items():
        paths[path] = {}
        for method in methods:
            success = '202' if path in ('/ip-relationship-jobs', '/ai/jobs', '/domain-precheck/vt-jobs') else '201' if path == '/admin/users' and method == 'POST' else '200'
            operation = {
                'operationId': method.lower() + '_' + (path.strip('/').replace('/', '_').replace('-', '_').replace('.', '_').replace('{', '').replace('}', '') or 'discovery'),
                'summary': method + ' ' + path,
                'description': DESCRIPTIONS[path],
                'x-roles': roles(path, method),
                'responses': {success: {'description': 'Accepted' if success == '202' else 'Success',
                                         'content': {'application/json': {'schema': (READ_RESPONSES if method == 'GET' else WRITE_RESPONSES).get(path, OBJECT)}}},
                              **{str(code): {'description': text, 'content': {'application/json': {'schema': {'$ref': '#/components/schemas/Error'}}}}
                                 for code, text in ((400, 'Invalid request'), (401, 'Authentication required'),
                                                    (403, 'Role, CSRF, origin, host or password-change restriction'),
                                                    (404, 'Unknown route/resource or expired/inaccessible job'),
                                                    (405, 'Method not allowed'), (409, 'Revision conflict'),
                                                    (413, 'Body too large'), (429, 'Login or queue capacity limit'),
                                                    (500, 'Internal failure'), (503, 'Service/audit unavailable'))}},
            }
            # Framing/body limits precede JSON dispatch; worker saturation can be an empty 503.
            for status in ('400', '413'):
                operation['responses'][status]['content']['text/plain'] = {'schema': STRING}
            operation['responses']['503']['description'] += '; worker saturation may return an empty body'
            if path.startswith('/domain-precheck/vt-jobs'):
                operation['x-max-body-bytes'] = 131072
                operation['x-max-retained-result-bytes'] = 1048576
            if path.startswith('/ai/'):
                operation['x-max-body-bytes'] = 16384
                operation['x-max-response-bytes'] = 32768
                for status in ('400', '404', '409', '413', '422', '429', '502', '503', '504'):
                    operation['responses'][status] = {
                        'description': 'Closed AI refusal or shared security/framing failure. Never automatically retry mutations.',
                        'content': {'application/json': {'schema': {'anyOf': [AI_ERROR, {'$ref': '#/components/schemas/Error'}]}}}}
                for status in ('400', '413'):
                    operation['responses'][status]['content']['text/plain'] = {'schema': STRING}
                operation['responses']['503']['description'] += ' Worker saturation may return an empty body.'
            if path == '/ai/settings':
                operation['x-max-response-bytes'] = 16384
                for status in ('400', '409', '413', '500', '503'):
                    operation['responses'][status] = {
                        'description': 'Closed settings refusal or shared security/framing failure. A failed or '
                                       'lost response does not prove rollback; reconcile with GET, never retry POST automatically.',
                        'content': {'application/json': {'schema': {
                            'anyOf': [AI_SETTINGS_ERROR, {'$ref': '#/components/schemas/Error'}]}}}}
                for status in ('400', '413'):
                    operation['responses'][status]['content']['text/plain'] = {'schema': STRING}
                operation['responses']['503']['description'] += ' Worker saturation may return an empty body.'
            if path in RESEND_PATHS:
                result_schema = PREVIEW_RESULT_SCHEMA if path.endswith('/preview') else CONFIRM_RESULT_SCHEMA
                operation['x-max-body-bytes'] = 4096
                for status, text in (('400', 'Invalid closed request'), ('404', 'Target not found'),
                                     ('409', 'Preview/source/configuration/destination conflict; not admitted'),
                                     ('429', 'Preview capacity or target cooldown; no automatic retry'),
                                     ('503', 'Unavailable or unknown admission; security/audit may also be unavailable; worker saturation may return an empty body')):
                    operation['responses'][status]['description'] = text
                    operation['responses'][status]['content']['application/json']['schema'] = {
                        'anyOf': [result_schema, {'$ref': '#/components/schemas/Error'}]}
                operation['responses']['429']['headers'] = {'Retry-After': {
                    'description': 'Only when bounded retry_after is present. Never automatically resend.',
                    'schema': {'type': 'integer', 'minimum': 0, 'maximum': 30}}}
                if path == '/delivery-resend':
                    operation['responses']['200']['description'] = 'Already queued: original counts, no new work'
                    operation['responses']['202'] = {'description': 'Durably queued, not delivered',
                        'content': {'application/json': {'schema': result_schema}}}
            if path in PREPARED_PATHS and method == 'GET':
                operation['description'] += ' read_mode=background is bounded to 200 display units and 1 MiB; follow page.next_offset. Domain display units are IP-role rows (empty domain counts one).'
                original = operation['responses']['200']['content']['application/json']['schema']
                operation['responses']['200']['content']['application/json']['schema'] = {'anyOf': [
                    original, obj({'unchanged': {'const': True}, 'view_version': STRING,
                                   'snapshot': OBJECT, 'page': OBJECT, 'enrichment': OBJECT},
                                  ('unchanged', 'view_version', 'snapshot', 'page'))]}
                operation['responses']['202'] = {'description': 'Prepared snapshot not ready; retain prior UI data with a warning.',
                    'content': {'application/json': {'schema': obj({'snapshot': OBJECT}, ('snapshot',))}}}
                operation['responses']['422'] = {'description': 'A complete entry cannot fit the prepared response budget; use explicit legacy JSON download.',
                    'content': {'application/json': {'schema': {'$ref': '#/components/schemas/Error'}}}}
            if path == '/delivery-health':
                operation['responses']['200']['content']['application/json']['schema'] = {
                    'oneOf': [HEALTH_SCHEMA, PROGRESS_SCHEMA]}
                operation.setdefault('parameters', []).append({
                    'name': 'progress', 'in': 'query', 'required': False,
                    'schema': {'type': 'string', 'enum': ['1']},
                    'description': 'Opt in to closed progress version 1. Duplicate/invalid selectors return 400. Omit for the exact legacy shape.'})
            if path == '/teams/test':
                for status, text in (('409', 'Not sent: saved/applied configuration conflict; reload settings'),
                                     ('429', 'Not sent: test in progress or cooldown; no automatic retry'),
                                     ('502', 'Send failed or delivery unknown; check Teams before another test'),
                                     ('503', 'Runtime unavailable; security/audit or worker capacity may also be unavailable')):
                    schema = TEAMS_TEST_RESULT if status != '503' else {
                        'anyOf': [TEAMS_TEST_RESULT, {'$ref': '#/components/schemas/Error'}]}
                    operation['responses'][status] = {
                        'description': text,
                        'content': {'application/json': {'schema': schema}}}
                operation['responses']['503']['description'] += '; worker saturation may return an empty body'
                operation['responses']['429']['headers'] = {'Retry-After': {
                    'description': 'Seconds, only when retry_after is present; do not automatically resend.',
                    'schema': {'type': 'integer', 'minimum': 0, 'maximum': 30}}}
            if path.endswith('/cancel') and not path.startswith(('/ai/', '/domain-precheck/vt-jobs/')):
                operation['responses']['409']['description'] = 'Already running or already finished; cancelled=false'
                operation['responses']['409']['content']['application/json']['schema'] = OBJECT
            params = []
            for token, pattern in PATTERNS.items():
                if token in path:
                    params.append({'name': token[1:-1], 'in': 'path', 'required': True,
                                   'schema': {'type': 'string', 'pattern': '^' + pattern + '$'}})
            if method == 'GET':
                for key, schema in QUERIES.get(path, {}).items():
                    params.append({'name': key, 'in': 'query', 'required': path in ('/history', '/ip', '/misp/search'), 'schema': schema})
            else:
                params.append({'name': 'Origin', 'in': 'header', 'required': True, 'schema': STRING,
                               'description': 'Exact server public origin, scheme + authority; no path.'})
                body = BODIES[path]
                if path == '/decoders/custom' and method == 'DELETE':
                    body = obj({'revision': REVISION, 'name': STRING, 'decoder_type': {'enum': ['TXT', 'A'], 'default': 'TXT'}}, ('revision', 'name'))
                operation['requestBody'] = {'required': True, 'content': {'application/json': {'schema': body}}}
                operation['security'] = [{'session': [], 'csrf': []}]
            if path == '/auth/csrf':
                operation['security'] = []
            elif path == '/auth/login':
                operation['security'] = [{'prelogin': [], 'csrf': []}]
            elif path == '/misp/search':
                operation['security'] = [{'session': [], 'csrf': []}]
            if path in ('/ips', '/domain-analysis'):
                operation['description'] += ' CSRF is required when include_vt is enabled; this conditional is described here rather than as unconditional OpenAPI security.'
            if path == '/admin/audit/export':
                operation['responses']['200'] = {
                    'description': 'One JSONL page',
                    'headers': {name: {'schema': INTEGER} for name in ('X-Total-Count', 'X-Next-Offset')},
                    'content': {'application/x-ndjson': {'schema': STRING}},
                }
            if params:
                operation['parameters'] = params
            paths[path][method.lower()] = operation
    return copy.deepcopy({
        'openapi': '3.1.0',
        'info': {'title': 'TraceDNS REST API', 'version': '1.0.0',
                 'description': 'Versioned facade over existing UI services. HTTPS required remotely. Cookie/CSRF authentication and existing RBAC/audit are shared. No CORS, Bearer tokens or process-control endpoint. See docs/API.md and SKILL.md.'},
        'servers': [{'url': PREFIX}], 'security': [{'session': []}], 'paths': paths,
        'components': {
            'securitySchemes': {
                'session': {'type': 'apiKey', 'in': 'cookie', 'name': 'td_session'},
                'prelogin': {'type': 'apiKey', 'in': 'cookie', 'name': 'td_pre'},
                'csrf': {'type': 'apiKey', 'in': 'header', 'name': 'X-CSRF-Token'},
            },
            'schemas': {'Domain': DOMAIN, 'Error': obj({'error': STRING, 'request_id': STRING, 'revision': INTEGER}, ('error',))},
        },
    })


if __name__ == '__main__':
    import json
    print(json.dumps(openapi_document(), ensure_ascii=False, indent=2, sort_keys=True))
