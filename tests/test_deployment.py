"""Disposable deployment defaults keep writes out of the application tree."""
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_version_uses_packaged_release_without_starting_monitor(tmp_path):
    result = subprocess.run(
        [sys.executable, ROOT / 'dns_monitor.py', '--version'], cwd=tmp_path,
        env={**os.environ, 'HOME': str(tmp_path)}, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == 0, result.stderr
    version = (ROOT / 'VERSION').read_text(encoding='ascii').strip()
    assert re.fullmatch(r'\d+\.\d+\.\d+', version)
    assert result.stdout == f'TraceDNS {version}\n'
    assert not list(tmp_path.iterdir())
    assert '!VERSION' in (ROOT / '.dockerignore').read_text().splitlines()


def test_cache_location_can_use_private_state_directory(tmp_path):
    cache = tmp_path / 'vt_cache.json'
    result = subprocess.run([sys.executable, '-c', 'import vt_lookup; print(vt_lookup.CACHE_FILE)'],
                            env={**os.environ, 'TRACEDNS_VT_CACHE_FILE': str(cache)},
                            cwd=ROOT, capture_output=True, check=True, text=True)
    assert result.stdout.strip() == str(cache)


def test_packaging_separates_runtime_state_from_sources():
    for name in ['Dockerfile', '.dockerignore', 'deploy/tracedns.service', 'deploy/healthcheck.py']:
        assert (ROOT / name).is_file(), name
    docker = (ROOT / 'Dockerfile').read_text()
    unit = (ROOT / 'deploy/tracedns.service').read_text()
    for config in (docker, unit):
        assert 'MISP_SIGHTING_BATCH_FILE=/var/lib/tracedns/' in config
        assert 'TRACEDNS_VT_CACHE_FILE=/var/lib/tracedns/' in config
        assert '--insecure-http' not in config
    assert 'USER tracedns' in docker and 'HEALTHCHECK' in docker
    assert 'User=tracedns' in unit and 'UMask=0077' in unit and 'ProtectSystem=strict' in unit
    assert (ROOT / '.dockerignore').read_text().splitlines()[0] == '**'


def test_compose_reuses_one_hardened_server_and_explicit_persistent_state():
    manifest = ROOT / 'compose.yaml'
    assert manifest.is_file()
    compose = yaml.safe_load(manifest.read_text())
    assert list(compose['services']) == ['tracedns']
    service = compose['services']['tracedns']
    assert service['build'] == '.'
    assert not {'user', 'entrypoint', 'command', 'healthcheck', 'privileged', 'network_mode'} & service.keys()
    assert service['ports'] == ['127.0.0.1:8000:8000']
    assert service['read_only'] is True and service['cap_drop'] == ['ALL']
    assert 'no-new-privileges:true' in service['security_opt']
    assert service['tmpfs'][0].split(':')[0] == '/tmp'
    assert service['volumes'] == ['state:/var/lib/tracedns']
    state = compose['volumes']['state']
    assert state['external'] is True and state['name'].startswith('${TRACEDNS_VOLUME:?')
    env = service['environment']
    assert env['TRACEDNS_PUBLIC_ORIGIN'].startswith('${TRACEDNS_PUBLIC_ORIGIN:?')
    assert env['TRACEDNS_TRUSTED_PROXY'] == '${TRACEDNS_TRUSTED_PROXY:-}'


def test_container_never_seeds_empty_targets_over_restored_history(tmp_path):
    # Relocate only the mount point. Stop at exec, before opening any real DB.
    script = (ROOT / 'deploy/start.sh').read_text()
    assert 'state=/var/lib/tracedns' in script
    script = script.replace('state=/var/lib/tracedns', 'state="$1"', 1)
    (tmp_path / 'dns_config.json_example').write_bytes((ROOT / 'dns_config.json_example').read_bytes())
    stub = tmp_path / 'python'
    stub.write_text('#!/bin/sh\necho monitor-started\n')
    stub.chmod(0o700)

    def run(state):
        return subprocess.run(
            ['sh', '-c', script, 'start.sh', str(state)], cwd=tmp_path, capture_output=True, text=True,
            env={'PATH': f'{tmp_path}:/usr/bin:/bin', 'TRACEDNS_PUBLIC_ORIGIN': 'https://tracedns.example'},
            timeout=5,
        )

    restored = tmp_path / 'restored'
    history = restored / 'dns_config.json.history'
    history.mkdir(parents=True)
    event = history / 'saved.test.json'
    event.write_text('{"events":[{"ts":5}]}')
    result = run(restored)
    assert result.returncode == 2 and 'monitor-started' not in result.stdout
    assert not (restored / 'dns_config.json').exists()
    assert event.read_text() == '{"events":[{"ts":5}]}'

    saved = restored / 'dns_config.json'
    saved.write_text('{"domains":["saved.test"]}')
    assert run(restored).stdout.strip() == 'monitor-started'
    assert saved.read_text() == '{"domains":["saved.test"]}'
    fresh = tmp_path / 'fresh'
    fresh.mkdir()
    assert run(fresh).stdout.strip() == 'monitor-started'
    assert (fresh / 'dns_config.json').read_bytes() == (ROOT / 'dns_config.json_example').read_bytes()


@pytest.mark.parametrize('suffix', [b'', b'\n'])
def test_docker_image_id_accepts_one_digest_with_or_without_newline(tmp_path, suffix):
    image = b'sha256:' + b'a3' * 32
    path = tmp_path / 'image.id'
    path.write_bytes(image + suffix)
    result = subprocess.run([sys.executable, ROOT / 'scripts/ci/docker_image_id.py', path],
                            capture_output=True, check=True)
    assert result.stdout == image + b'\n'


@pytest.mark.parametrize('data', [b'', b'sha256:abc', b'latest', b'sha256:' + b'a' * 64 + b'\nextra',
                                  b'sha256:' + b'a' * 63 + b'\x00a', b'sha256:' + b'g' * 64])
def test_docker_image_id_rejects_invalid_or_ambiguous_output(tmp_path, data):
    path = tmp_path / 'image.id'
    path.write_bytes(data)
    result = subprocess.run([sys.executable, ROOT / 'scripts/ci/docker_image_id.py', path], capture_output=True)
    assert result.returncode != 0 and not result.stdout
    assert b'invalid Docker image ID' in result.stderr
