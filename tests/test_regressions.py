"""Regression coverage for real SDK serialization, permissions and snapshot fields."""
from pathlib import Path
from dataclasses import replace

import pytest

from alidns_mcp.backend import AliDNS
from alidns_mcp.config import SafeError, Settings
from alidns_mcp.service import DNSService
from alidns_mcp.storage import private_database
from test_service import FakeBackend, Clock


def settings(path):
    return Settings(token='x' * 40, domains=frozenset({'example.com'}),
                    hosts=('localhost',), db_path=str(path))


def test_real_sdk_filter_serialization():
    cloud = AliDNS.__new__(AliDNS)
    calls = []
    cloud._call = lambda action, request: calls.append((action, request.to_map())) or {}
    cloud.list_records('example.com', 2, 100, 'www', 'A')
    assert calls == [('describe_domain_records', {'DomainName': 'example.com', 'PageNumber': 2,
        'PageSize': 100, 'RRKeyWord': 'www', 'TypeKeyWord': 'A', 'SearchMode': 'COMBINATION'})]


@pytest.mark.parametrize('status,expected', [('ENABLE', 'Enable'), ('DISABLE', 'Disable')])
def test_real_sdk_status_serialization(status, expected):
    cloud = AliDNS.__new__(AliDNS)
    calls = []
    cloud._call = lambda action, request: calls.append((action, request.to_map())) or {}
    cloud.mutate('set_status', 'example.com', '123', {'Status': status})
    assert calls == [('set_domain_record_status', {'RecordId': '123', 'Status': expected})]


def test_sdk_write_request_fields():
    cloud = AliDNS.__new__(AliDNS)
    calls = []
    cloud._call = lambda action, request: calls.append((action, request.to_map())) or {}
    after = {'RR': 'mail', 'Type': 'MX', 'Value': 'mail.example.com', 'TTL': 600,
             'Priority': 10, 'Line': 'default'}
    cloud.mutate('add', 'example.com', None, after)
    cloud.mutate('update', 'example.com', '123', after)
    cloud.mutate('delete', 'example.com', '123', None)
    assert calls[0][1] == {**after, 'DomainName': 'example.com'}
    assert calls[1][1] == {**after, 'RecordId': '123'}
    assert calls[2] == ('delete_domain_record', {'RecordId': '123'})


def test_status_read_normalized_and_noop_rejected(tmp_path):
    cloud = FakeBackend()
    cloud.records['101']['Status'] = 'Enable'
    service = DNSService(settings(tmp_path / 'state.db'), cloud, Clock())
    try:
        assert service.get_record('example.com', '101')['Status'] == 'ENABLE'
        with pytest.raises(SafeError, match='already'):
            service.prepare_change('example.com', 'set_status', record_id='101', status='ENABLE')
    finally:
        service.close()


def test_weight_change_from_list_blocks_apply(tmp_path):
    cloud = FakeBackend()
    cloud.records['101']['Weight'] = 10
    original_info = cloud.get_record
    def info_without_weight(record_id):
        result = original_info(record_id)
        result.pop('Weight', None)
        return result
    cloud.get_record = info_without_weight
    service = DNSService(settings(tmp_path / 'state.db'), cloud, Clock())
    try:
        plan = service.prepare_change('example.com', 'delete', record_id='101')
        assert plan['before']['Weight'] == 10
        cloud.records['101']['Weight'] = 20
        with pytest.raises(SafeError, match='Precondition'):
            service.apply_change(plan['plan_id'], plan['confirmation_token'])
        assert not cloud.mutations
    finally:
        service.close()


def test_private_storage_created_and_wal_permissions(tmp_path):
    path = tmp_path / 'private' / 'state.db'
    service = DNSService(settings(path), FakeBackend(), Clock())
    try:
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700
        private_database(str(path))
    finally:
        service.close()


@pytest.mark.parametrize('case', ['wide_directory', 'wide_file', 'symlink', 'hardlink'])
def test_unsafe_storage_rejected(tmp_path, case):
    directory = tmp_path / 'private'
    directory.mkdir(mode=0o700)
    path = directory / 'state.db'
    if case == 'wide_directory':
        directory.chmod(0o755)
    elif case == 'wide_file':
        path.touch(mode=0o644)
    else:
        source = directory / 'source'
        source.touch(mode=0o600)
        if case == 'symlink':
            path.symlink_to(source)
        else:
            path.hardlink_to(source)
    with pytest.raises((SafeError, OSError)):
        private_database(str(path))


def test_sample_and_short_tokens_rejected(tmp_path):
    for token in ('short', 'REPLACE_WITH_A_RANDOM_TOKEN_AT_LEAST_32_CHARACTERS', '密' * 40):
        with pytest.raises(SafeError):
            replace(settings(tmp_path / 'state.db'), token=token)
