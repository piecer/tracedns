#!/usr/bin/env python3
"""Small, explicit structural ratchets for the maintained feature boundaries.

This is not a quality score or a repository-wide style checker. It reads only
listed source files, never imports product code, and never scans operator data.
Changing a budget requires reviewing the ownership boundary in MAINTAINABILITY.md.
"""
import argparse
import ast
from html.parser import HTMLParser
import json
from pathlib import Path
from urllib.parse import urlsplit


PURE_IMPORTS = ('__future__', 'collections', 'dataclasses', 'ipaddress', 're', 'typing')
RULES = {
    'http_api_handlers.py': {
        'max_lines': 1080,
        'functions': {'_handle_domain_precheck': 30, '_handle_domain_analysis': 25, 'attach_api_handlers': 950},
    },
    'tracedns/ip_list.py': {
        'max_lines': 800, 'max_function_lines': 100,
        'forbidden_imports': ('http_api_handlers', 'http_server', 'vt_lookup'),
    },
    'http_api/domain_precheck.py': {
        'max_lines': 850, 'max_function_lines': 180,
        'forbidden_imports': ('http_api_handlers', 'http_server'),
    },
    'http_api/domain_analysis.py': {
        'max_lines': 220, 'max_function_lines': 55,
        'forbidden_imports': ('http_api_handlers', 'http_server', 'vt_lookup'),
    },
    'http_api/ip_projection.py': {'max_lines': 180, 'allowed_imports': PURE_IMPORTS},
    'http_api/relationship_handlers.py': {
        'max_lines': 1730, 'functions': {'handle_ip_relationship_analysis': 550},
    },
    'tracedns/relationship_presentation.py': {
        'max_lines': 240, 'max_function_lines': 125, 'allowed_imports': PURE_IMPORTS,
    },
    'http_api/relationship_topology.py': {
        'max_lines': 330, 'max_function_lines': 100, 'allowed_imports': PURE_IMPORTS + ('heapq',),
    },
    'http_api/relationship_scoring.py': {
        'max_lines': 430, 'allowed_imports': PURE_IMPORTS,
        'functions': {'_compare_features': 220},
    },
    'txt_decoder.py': {
        'max_lines': 1260,
        'functions': {'register_custom_decoder': 40, 'create_custom_decoder': 12},
    },
    'dns_frontend.js': {'max_lines': 6220},
    'static/relationship_graph.js': {'max_lines': 300},
    'static/relationship_map.js': {'max_lines': 320},
    'ui_target_identity.js': {'max_lines': 90},
    'ui_query_results.js': {'max_lines': 55},
    'static/query_history.js': {'max_lines': 100},
    'static/domain_verify_view.js': {'max_lines': 340},
    'static/research_evidence.js': {'max_lines': 400},
    'tracedns/research_evidence.py': {
        'max_lines': 420, 'max_function_lines': 80, 'allowed_imports': PURE_IMPORTS + ('datetime',),
    },
    'tracedns/research_iocs.py': {
        'max_lines': 250, 'max_function_lines': 60,
        'forbidden_imports': ('http_api_handlers', 'http_server', 'vt_lookup', 'subprocess', 'socket', 'requests'),
    },
    'static/history_view.js': {'max_lines': 150},
    'delivery_health.js': {'max_lines': 360},
    'ai_settings.js': {'max_lines': 290},
}


def _imports(node):
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        return ['.' * node.level + (node.module or alias.name) for alias in node.names]
    return []


def _check_imports(path, tree, rule):
    errors = []
    allowed = rule.get('allowed_imports')
    forbidden = rule.get('forbidden_imports', ())
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        for name in _imports(node):
            root = name.split('.')[0]
            if allowed is not None and root not in allowed:
                errors.append(f'{path}:{node.lineno}: pure module cannot import {name}')
            if any(name == banned or name.startswith(banned + '.') for banned in forbidden):
                errors.append(f'{path}:{node.lineno}: forbidden dependency {name}')
    return errors


def _check_functions(path, tree, rule):
    errors, functions = [], {}
    targets = rule.get('functions', {})
    maximum = rule.get('max_function_lines')
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        size = (node.end_lineno or node.lineno) - node.lineno + 1
        if node.name in targets and node.name in functions:
            errors.append(f'{path}:{node.lineno}: duplicate constrained function {node.name}')
        functions[node.name] = size
        limit = targets.get(node.name, maximum)
        if limit is not None and size > limit:
            errors.append(f'{path}:{node.lineno}: function {node.name} lines {size} > {limit}')
    for missing in targets.keys() - functions.keys():
        errors.append(f'{path}: missing constrained function {missing}')
    return errors, functions


def check_sources(root, rules):
    """Return violations and measurements without executing the listed sources."""
    root = Path(root).resolve()
    errors, measurements = [], {}
    for path, rule in rules.items():
        relative = Path(path)
        source = (root / relative).resolve()
        if relative.is_absolute() or '..' in relative.parts or not source.is_relative_to(root):
            errors.append(f'{path}: source path must stay inside selected root')
            continue
        try:
            text = source.read_text(encoding='utf-8')
        except (OSError, UnicodeError) as exc:
            errors.append(f'{path}: cannot read source ({type(exc).__name__})')
            continue
        size = len(text.splitlines())
        measurements[path] = {'lines': size}
        limit = rule.get('max_lines')
        if limit is not None and size > limit:
            errors.append(f'{path}: physical lines {size} > {limit}')
        if source.suffix != '.py':
            continue
        try:
            tree = ast.parse(text, filename=path)
        except SyntaxError as exc:
            errors.append(f'{path}:{exc.lineno}: invalid Python syntax')
            continue
        errors.extend(_check_imports(path, tree, rule))
        function_errors, functions = _check_functions(path, tree, rule)
        errors.extend(function_errors)
        measurements[path]['functions'] = functions
    return errors, measurements


class _ScriptTags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        if tag == 'script':
            values = dict(attrs)
            if 'src' in values:
                self.scripts.append(values)


# HTML's classic-script check matches a JavaScript MIME essence, not a
# response Content-Type with parameters (WHATWG MIME Sniffing, §4.6).
_JAVASCRIPT_TYPES = {
    'application/ecmascript', 'application/javascript', 'application/x-ecmascript',
    'application/x-javascript', 'text/ecmascript', 'text/javascript', 'text/jscript',
    'text/livescript', 'text/x-ecmascript', 'text/x-javascript',
    *(f'text/javascript1.{minor}' for minor in range(6)),
}


def is_synchronous_classic(entry):
    if {'async', 'defer', 'nomodule'}.intersection(entry):
        return False
    if 'type' in entry:
        # An empty attribute defaults to JavaScript; whitespace alone does not.
        kind = (entry['type'] or 'text/javascript').strip(' \t\n\f\r')
    else:
        kind = 'text/' + (entry.get('language') or 'javascript')
    return kind.lower() in _JAVASCRIPT_TYPES


def check_script_order(path, dependencies, main):
    """Classic factory definitions must load once, synchronously, before main."""
    parser = _ScriptTags()
    try:
        parser.feed(Path(path).read_text(encoding='utf-8'))
    except (OSError, UnicodeError) as exc:
        return [f'{Path(path).name}: cannot read script wiring ({type(exc).__name__})']
    errors = []
    names = []
    for entry in parser.scripts:
        url = urlsplit(entry['src'])
        name = url.path.removeprefix('./').removeprefix('/')
        names.append(name if not url.scheme and not url.netloc else '')
    for name in [*dependencies, main]:
        if names.count(name) != 1:
            errors.append(f'{Path(path).name}: expected one script for {name}')
            continue
        entry = parser.scripts[names.index(name)]
        if not is_synchronous_classic(entry):
            errors.append(f'{Path(path).name}: {name} must retain synchronous classic loading')
        if name != main and main in names and names.index(name) >= names.index(main):
            errors.append(f'{Path(path).name}: {name} must load before {main}')
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--json', action='store_true', help='emit machine-readable measurements and violations')
    args = parser.parse_args(argv)
    errors, measurements = check_sources(args.root, RULES)
    errors.extend(check_script_order(args.root / 'dns_frontend.html',
                                     ['delivery_health.js', 'ai_settings.js', 'static/history_view.js',
                                      'static/domain_verify_view.js', 'static/research_evidence.js',
                                      'ui_target_identity.js', 'ui_query_results.js', 'static/query_history.js',
                                      'static/relationship_map.js', 'static/relationship_graph.js'],
                                     'dns_frontend.js'))
    if args.json:
        print(json.dumps({'measurements': measurements, 'violations': errors}, sort_keys=True, indent=2))
    elif errors:
        print('\n'.join(errors))
    else:
        print(f'Maintainability contracts passed ({len(RULES)} bounded sources).')
    return 1 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
