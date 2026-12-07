"""Offline security and change-plan regression tests; no SDK client is instantiated."""
import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from alidns_mcp.backend import AliDNS, CloudError
from alidns_mcp.config import SafeError, Settings
from alidns_mcp.service import DNSService


class FakeBackend:
    def __init__(self):
        self.records = {
            '101': {'DomainName': 'example.com', 'RecordId': '101', 'RR': 'www',
                    'Type': 'A', 'Value': '192.0.2.1', 'TTL': 600,
                    'Line': 'default', 'Status': 'ENABLE'},
            '202': {'DomainName': 'other.com', 'RecordId': '202', 'RR': 'www',
                    'Type': 'A', 'Value': '192.0.2.2', 'TTL': 600,
                    'Line': 'default', 'Status': 'ENABLE'},
        }
        self.mutations = []
        self.fail_reads = False
        self.fail_mutation = False
        self.next_id = 300
        self.lock = threading.Lock()

    def list_domains(self, page_number, page_size):
        domains = [{'DomainName': d} for d in ('example.com', 'other.com', 'evil.com')]
        start = (page_number - 1) * page_size
        return {'Domains': {'Domain': domains[start:start + page_size]}, 'TotalCount': len(domains)}

    def list_records(self, domain, page_number=1, page_size=100, rr_keyword=None, record_type=None):
        if self.fail_reads:
            raise CloudError('upstream failure')
        rows = [r for r in self.records.values() if r['DomainName'] == domain
                and (rr_keyword is None or r['RR'].lower() == rr_keyword.lower())
                and (record_type is None or r['Type'] == record_type)]
        start = (page_number - 1) * page_size
        return {'DomainRecords': {'Record': copy.deepcopy(rows[start:start + page_size])}, 'TotalCount': len(rows)}

    def get_record(self, record_id):
        if self.fail_reads:
            raise CloudError('upstream failure')
        return copy.deepcopy(self.records[record_id])

    def mutate(self, operation, domain, record_id, after):
        with self.lock:
            self.mutations.append((operation, domain, record_id, copy.deepcopy(after)))
            if self.fail_mutation:
                raise RuntimeError('SECRET_SDK_PAYLOAD')
            if operation == 'add':
                self.next_id += 1
                record_id = str(self.next_id)
                self.records[record_id] = {**copy.deepcopy(after), 'DomainName': domain,
                                           'RecordId': record_id, 'Status': 'ENABLE'}
            elif operation == 'delete':
                del self.records[record_id]
            elif operation == 'update':
                self.records[record_id] = copy.deepcopy(after)
            elif operation == 'set_status':
                self.records[record_id]['Status'] = after['Status']
            else:
                raise AssertionError('unexpected mutation')
            return {'RecordId': record_id}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def env(tmp_path):
    settings = Settings(token='x' * 32, domains=frozenset({'example.com', 'other.com'}),
                        hosts=('localhost',), db_path=str(tmp_path / 'state.sqlite3'), plan_ttl=30)
    backend, clock = FakeBackend(), Clock()
    service = DNSService(settings, backend, clock)
    yield service, backend, clock
    service.close()


def prepare(service, operation='add', **overrides):
    args = {
        'add': dict(rr='new', record_type='A', value='192.0.2.10'),
        'update': dict(record_id='101', value='192.0.2.11'),
        'delete': dict(record_id='101'),
        'set_status': dict(record_id='101', status='DISABLE'),
    }[operation]
    args.update(overrides)
    return service.prepare_change('example.com', operation, **args)


def apply(service, plan):
    return service.apply_change(plan['plan_id'], plan['confirmation_token'])


def state(service, plan):
    return service.db.execute('SELECT state FROM plans WHERE id=?', (plan['plan_id'],)).fetchone()[0]


def test_allowlist_scopes_and_list_filter(env):
    service, backend, _ = env
    assert [r['DomainName'] for r in service.list_domains()['domains']] == ['example.com', 'other.com']
    for call in (lambda: service.list_records('evil.com'),
                 lambda: service.get_record('evil.com', '101'),
                 lambda: service.prepare_change('evil.com', 'add', rr='x', record_type='A', value='192.0.2.1')):
        with pytest.raises(SafeError, match='not in'):
            call()
    assert not backend.mutations


@pytest.mark.parametrize('operation', ['update', 'delete', 'set_status'])
def test_cross_domain_record_id_rejected(env, operation):
    service, backend, _ = env
    with pytest.raises(SafeError, match='does not belong'):
        service.get_record('example.com', '202')
    with pytest.raises(SafeError, match='does not belong'):
        prepare(service, operation, record_id='202')
    assert not backend.mutations


@pytest.mark.parametrize('operation', ['add', 'update', 'delete', 'set_status'])
def test_plan_apply_success_and_prepare_never_mutates(env, operation):
    service, backend, _ = env
    original = copy.deepcopy(backend.records)
    plan = prepare(service, operation)
    assert backend.records == original and backend.mutations == []
    assert state(service, plan) == 'prepared'
    assert apply(service, plan)['state'] == 'applied'
    assert len(backend.mutations) == 1
    assert state(service, plan) == 'applied'
    if operation == 'add':
        assert backend.records['301']['Value'] == '192.0.2.10'
    elif operation == 'update':
        assert backend.records['101']['Value'] == '192.0.2.11'
    elif operation == 'delete':
        assert '101' not in backend.records
    else:
        assert backend.records['101']['Status'] == 'DISABLE'
    assert [event['event'] for event in service.list_audit()['events']] == ['applied', 'executing', 'prepared']


def test_bad_token_does_not_consume_plan(env):
    service, backend, _ = env
    plan = prepare(service)
    with pytest.raises(SafeError, match='Invalid plan or confirmation token'):
        service.apply_change(plan['plan_id'], plan['confirmation_token'] + 'bad')
    assert state(service, plan) == 'prepared' and not backend.mutations
    assert apply(service, plan)['state'] == 'applied'


def test_expiration_at_boundary(env):
    service, backend, clock = env
    plan = prepare(service)
    clock.now = plan['expires_at']
    with pytest.raises(SafeError, match='expired'):
        apply(service, plan)
    assert not backend.mutations


def test_plan_single_use(env):
    service, backend, _ = env
    plan = prepare(service)
    apply(service, plan)
    with pytest.raises(SafeError, match='consumed'):
        apply(service, plan)
    assert len(backend.mutations) == 1


@pytest.mark.parametrize('operation', ['add', 'update', 'delete', 'set_status'])
def test_stale_precondition_consumes_without_mutation(env, operation):
    service, backend, _ = env
    plan = prepare(service, operation)
    if operation == 'add':
        backend.records['303'] = {'DomainName': 'example.com', 'RecordId': '303', 'RR': 'new',
                                  'Type': 'A', 'Value': '192.0.2.44', 'TTL': 600,
                                  'Line': 'default', 'Status': 'ENABLE'}
    else:
        backend.records['101']['TTL'] = 120
    with pytest.raises(SafeError, match='Precondition check failed'):
        apply(service, plan)
    assert state(service, plan) == 'failed' and not backend.mutations
    with pytest.raises(SafeError, match='consumed'):
        apply(service, plan)


def test_read_only_blocks_prepare_and_apply(env):
    service, backend, clock = env
    plan = prepare(service)
    readonly = DNSService(replace(service.settings, read_only=True), backend, clock)
    try:
        assert readonly.get_record('example.com', '101')['RecordId'] == '101'
        with pytest.raises(SafeError, match='read-only'):
            prepare(readonly)
        with pytest.raises(SafeError, match='read-only'):
            apply(readonly, plan)
        assert state(service, plan) == 'prepared' and not backend.mutations
    finally:
        readonly.close()


def test_sdk_errors_are_redacted_without_network():
    class Client:
        def example_with_options(self, request, runtime):
            raise RuntimeError('SECRET_SDK_PAYLOAD https://private.invalid/?credential=secret')
    backend = AliDNS.__new__(AliDNS)
    backend.client = Client()
    with pytest.raises(CloudError) as exc:
        backend._call('example', object())
    assert 'SECRET_SDK_PAYLOAD' not in str(exc.value)
    assert 'credential' not in str(exc.value)
    assert exc.value.__suppress_context__


def test_write_error_uncertain_never_replayed_or_leaks(env):
    service, backend, _ = env
    plan = prepare(service)
    backend.fail_mutation = True
    with pytest.raises(SafeError, match='uncertain') as exc:
        apply(service, plan)
    assert 'SECRET_SDK_PAYLOAD' not in str(exc.value)
    assert state(service, plan) == 'uncertain' and len(backend.mutations) == 1
    with pytest.raises(SafeError, match='consumed'):
        apply(service, plan)
    assert len(backend.mutations) == 1


@pytest.mark.parametrize('operation', ['add', 'update'])
def test_preflight_read_failure_marks_failed_without_write(env, operation):
    service, backend, _ = env
    plan = prepare(service, operation)
    backend.fail_reads = True
    with pytest.raises(SafeError, match='no mutation attempted') as exc:
        apply(service, plan)
    assert 'upstream failure' not in str(exc.value)
    assert state(service, plan) == 'failed' and not backend.mutations
    with pytest.raises(SafeError, match='consumed'):
        apply(service, plan)


@pytest.mark.parametrize('overrides', [
    {'record_type': 'MX', 'value': 'mail.example.com', 'priority': 0},
    {'record_type': 'MX', 'value': 'mail.example.com', 'priority': 51},
    {'record_type': 'MX', 'value': 'mail.example.com', 'priority': True},
    {'record_type': 'A', 'value': '2001:db8::1'},
    {'record_type': 'AAAA', 'value': '192.0.2.10'},
    {'value': 'not-an-ip'},
    {'ttl': 59}, {'ttl': 86401}, {'ttl': True}, {'ttl': '600'},
    {'rr': 'bad.*.name'}, {'line': 'bad line'}, {'record_type': 'BOGUS'},
])
def test_invalid_record_fields_rejected(env, overrides):
    service, backend, _ = env
    with pytest.raises(SafeError):
        prepare(service, **overrides)
    assert not backend.mutations


@pytest.mark.parametrize('priority,ttl', [(1, 60), (50, 86400)])
def test_mx_priority_and_ttl_boundaries_valid(env, priority, ttl):
    service, _, _ = env
    plan = prepare(service, record_type='MX', value='MAIL.Example.COM.', priority=priority, ttl=ttl)
    assert plan['after']['Value'] == 'mail.example.com'
    assert plan['after']['Priority'] == priority and plan['after']['TTL'] == ttl
    assert apply(service, plan)['state'] == 'applied'


def test_persistent_restart_and_no_plaintext_token(env):
    service, backend, clock = env
    plan = prepare(service)
    token = plan['confirmation_token']
    assert token not in '\n'.join(service.db.iterdump())
    for path in (service.settings.db_path, service.settings.db_path + '-wal', service.settings.db_path + '-shm'):
        from pathlib import Path
        p = Path(path)
        if p.exists():
            assert token.encode() not in p.read_bytes()
    restarted = DNSService(service.settings, backend, clock)
    try:
        assert apply(restarted, plan)['state'] == 'applied'
        with pytest.raises(SafeError, match='consumed'):
            apply(service, plan)
        assert len(backend.mutations) == 1
    finally:
        restarted.close()


@pytest.mark.parametrize('operation,extra', [
    ('add', {'record_id': '101'}), ('add', {'status': 'ENABLE'}),
    ('update', {'status': 'DISABLE'}), ('delete', {'rr': 'x'}),
    ('delete', {'status': 'ENABLE'}), ('set_status', {'ttl': 600}),
])
def test_irrelevant_parameters_rejected(env, operation, extra):
    service, backend, _ = env
    with pytest.raises(SafeError):
        prepare(service, operation, **extra)
    assert not backend.mutations


def test_unsupported_operation_and_unknown_parameter_rejected(env):
    service, backend, _ = env
    with pytest.raises(SafeError, match='operation'):
        service.prepare_change('example.com', 'replace')
    with pytest.raises(TypeError):
        service.prepare_change('example.com', 'delete', record_id='101', unexpected='x')
    assert not backend.mutations


def test_audit_does_not_store_confirmation_token(env):
    service, _, _ = env
    plan = prepare(service)
    apply(service, plan)
    assert plan['confirmation_token'] not in json.dumps(service.list_audit())
    assert plan['confirmation_token'] not in '\n'.join(service.db.iterdump())


def test_concurrent_duplicate_apply_single_write(env):
    service, backend, _ = env
    plan = prepare(service)
    barrier = threading.Barrier(2)
    def attempt():
        barrier.wait(timeout=5)
        try:
            return apply(service, plan)['state']
        except SafeError as exc:
            return str(exc)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: attempt(), range(2)))
    assert results.count('applied') == 1
    assert sum('consumed' in result for result in results) == 1
    assert len(backend.mutations) == 1
