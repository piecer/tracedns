"""Disposable deployment defaults keep writes out of the application tree."""
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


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
