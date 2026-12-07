"""Persistent, single-use change plans; serialized single-worker execution."""
from __future__ import annotations
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time

from .backend import CloudError
from .config import SafeError, Settings, domain_name
from .storage import private_database

FIELDS = ('DomainName', 'RecordId', 'RR', 'Type', 'Value', 'TTL', 'Priority', 'Line', 'Status', 'Locked', 'Weight', 'LbaStatus')
TYPES = {'A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA', 'REDIRECT_URL', 'FORWARD_URL'}


def dump(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))


def snapshot(record):
    result = {k: record[k] for k in FIELDS if k in record}
    if isinstance(result.get('Status'), str):
        result['Status'] = result['Status'].upper()
    return result


def pagination(page_number, page_size):
    if type(page_number) is not int or type(page_size) is not int or page_number < 1 or not 1 <= page_size <= 100:
        raise SafeError('page_number >= 1; page_size between 1 and 100')


def record_id_checked(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,64}', value):
        raise SafeError('record_id must be a numeric string')
    return value


def validate_record(record):
    rr = record.get('RR')
    if not isinstance(rr, str) or not rr or len(rr) > 253:
        raise SafeError('rr is required; use @ for the zone apex, or a relative ASCII/punycode name')
    if rr != '@':
        labels = rr.split('.')
        if any(not re.fullmatch(r'[A-Za-z0-9_*-]{1,63}', x) for x in labels) or any('*' in x for x in labels[1:]) or ('*' in labels[0] and labels[0] != '*'):
            raise SafeError('Invalid relative rr; wildcard must be the first whole label')
    record['RR'] = rr.lower()
    kind = record.get('Type', '').upper()
    if kind not in TYPES:
        raise SafeError('Unsupported type; supported: ' + ', '.join(sorted(TYPES)))
    record['Type'] = kind
    value = record.get('Value')
    if not isinstance(value, str) or not value or len(value.encode('utf-8')) > 4096 or '\x00' in value:
        raise SafeError('value must contain 1–4096 UTF-8 bytes and no NUL')
    if kind in ('A', 'AAAA'):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise SafeError('Invalid IP address') from None
        if address.version != (4 if kind == 'A' else 6):
            raise SafeError('IP address family does not match record type')
        record['Value'] = str(address)
    elif kind in ('CNAME', 'NS', 'MX'):
        record['Value'] = domain_name(value)
    ttl = record.get('TTL')
    if type(ttl) is not int or not 60 <= ttl <= 86400:
        raise SafeError('ttl must be an integer between 60 and 86400; plan-specific Alibaba limits also apply')
    if not isinstance(record.get('Line'), str) or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', record['Line']):
        raise SafeError('Invalid DNS line code')
    if kind == 'MX':
        priority = record.get('Priority')
        if type(priority) is not int or not 1 <= priority <= 50:
            raise SafeError('MX priority must be between 1 and 50')
    else:
        record.pop('Priority', None)
    return record


class DNSService:
    def __init__(self, settings: Settings, backend, clock=time.time):
        self.settings, self.backend, self.clock = settings, backend, clock
        self.lock = threading.RLock()
        private_database(settings.db_path)
        self.db = sqlite3.connect(settings.db_path, check_same_thread=False, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS plans (
          id TEXT PRIMARY KEY, token_hash TEXT NOT NULL, expires REAL NOT NULL,
          state TEXT NOT NULL, body TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit (
          id INTEGER PRIMARY KEY, at REAL NOT NULL, event TEXT NOT NULL,
          domain TEXT NOT NULL, plan_id TEXT, details TEXT NOT NULL);
        ''')
        self.db.commit()

    def close(self):
        self.db.close()

    def _audit(self, event, domain, plan_id, details):
        self.db.execute('INSERT INTO audit(at,event,domain,plan_id,details) VALUES (?,?,?,?,?)',
                        (self.clock(), event, domain, plan_id, dump(details)))

    def list_domains(self, page_number=1, page_size=100):
        pagination(page_number, page_size)
        data = self.backend.list_domains(page_number, page_size)
        records = data.get('Domains', {}).get('Domain', [])
        return {'domains': [r for r in records if r.get('DomainName') in self.settings.domains],
                'page_number': page_number, 'page_size': page_size,
                'has_more': page_number * page_size < data.get('TotalCount', 0),
                'note': 'Account pagination, filtered by exact allowlist; a page may be empty.'}

    def list_records(self, domain, page_number=1, page_size=100, rr_keyword=None, record_type=None):
        domain = self.settings.scope(domain)
        pagination(page_number, page_size)
        return self.backend.list_records(domain, page_number, page_size, rr_keyword, record_type)

    def get_record(self, domain, record_id):
        domain = self.settings.scope(domain)
        record_id = record_id_checked(record_id)
        record = self.backend.get_record(record_id)
        if domain_name(record.get('DomainName', '')) != domain or str(record.get('RecordId')) != record_id:
            raise SafeError('Record does not belong to the requested allowed domain')
        detail = snapshot(record)
        # The info endpoint omits Weight/LbaStatus. Merge the matching list entry,
        # refusing inconsistent dual reads instead of approving an incomplete snapshot.
        matches = [r for r in self._matching_records(domain, detail['RR'], detail['Type'])
                   if str(r.get('RecordId')) == record_id]
        if len(matches) != 1:
            raise SafeError('Record is missing or ambiguous in the zone list; query again')
        listed = matches[0]
        if any(detail[k] != listed[k] for k in detail.keys() & listed.keys()):
            raise SafeError('Record changed during the query; query again')
        return {**listed, **detail}

    def _matching_records(self, domain, rr, kind):
        page, result = 1, []
        while True:
            data = self.backend.list_records(domain, page, 100, rr, kind)
            rows = data.get('DomainRecords', {}).get('Record', [])
            for row in rows:
                if domain_name(row.get('DomainName', '')) != domain:
                    raise SafeError('Cloud returned a record from an unexpected domain')
                if row.get('RR', '').lower() == rr.lower() and row.get('Type', '').upper() == kind.upper():
                    result.append(snapshot(row))
            if page * 100 >= data.get('TotalCount', 0):
                return result
            page += 1
            if page > 100:
                raise SafeError('Too many matching records to safely compare')

    def _writable(self):
        if self.settings.read_only:
            raise SafeError('Server is in read-only mode')

    @staticmethod
    def _rrset_hash(rows):
        return hashlib.sha256(dump(sorted(rows, key=dump)).encode()).hexdigest()

    def prepare_change(self, domain, operation, record_id=None, rr=None, record_type=None,
                       value=None, ttl=None, priority=None, line=None, status=None):
        self._writable()
        domain = self.settings.scope(domain)
        if operation not in ('add', 'update', 'delete', 'set_status'):
            raise SafeError('operation must be add, update, delete or set_status')
        edits = {'RR': rr, 'Type': record_type, 'Value': value, 'TTL': ttl, 'Priority': priority, 'Line': line}
        with self.lock:
            before, after, rrset_hash = None, None, None
            if operation == 'add':
                if record_id is not None or status is not None:
                    raise SafeError('add does not accept record_id or status')
                if rr is None or record_type is None or value is None:
                    raise SafeError('add requires rr, record_type and value')
                after = validate_record({
                    'RR': rr, 'Type': record_type, 'Value': value,
                    'TTL': 600 if ttl is None else ttl,
                    'Priority': 1 if priority is None else priority,
                    'Line': 'default' if line is None else line,
                })
                matches = self._matching_records(domain, after['RR'], after['Type'])
                if any(r.get('RR', '').lower() == after['RR'] and r.get('Type') == after['Type']
                       and r.get('Value') == after['Value'] and r.get('Line', 'default') == after['Line'] for r in matches):
                    raise SafeError('An equivalent record already exists; inspect it instead of adding again')
                rrset_hash = self._rrset_hash(matches)
            else:
                before = self.get_record(domain, record_id)
                if before.get('Locked') is True:
                    raise SafeError('Record is locked by Alibaba DNS')
                if operation == 'update':
                    if status is not None:
                        raise SafeError('Use set_status to change record status')
                    if all(v is None for v in edits.values()):
                        raise SafeError('update requires at least one changed field')
                    after = dict(before)
                    after.update({k: v for k, v in edits.items() if v is not None})
                    if after.get('Type', '').upper() == 'MX' and 'Priority' not in after:
                        after['Priority'] = 1
                    validate_record(after)
                    if after == before:
                        raise SafeError('No effective change')
                else:
                    if any(v is not None for v in edits.values()):
                        raise SafeError('delete/set_status do not accept record field edits')
                    if operation == 'delete' and status is not None:
                        raise SafeError('delete does not accept status')
                    if operation == 'set_status':
                        if status not in ('ENABLE', 'DISABLE'):
                            raise SafeError('status must be ENABLE or DISABLE')
                        if status == before.get('Status'):
                            raise SafeError('Record already has the requested status')
                        after = {**before, 'Status': status}
            plan = {'domain': domain, 'operation': operation, 'record_id': record_id,
                    'before': before, 'after': after, 'rrset_hash': rrset_hash}
            plan_id, token = secrets.token_urlsafe(24), secrets.token_urlsafe(32)
            expires = self.clock() + self.settings.plan_ttl
            with self.db:
                pending = self.db.execute("SELECT count(*) FROM plans WHERE state='prepared' AND expires>?", (self.clock(),)).fetchone()[0]
                if pending >= 1000:
                    raise SafeError('Too many pending plans; wait for them to expire')
                self.db.execute('INSERT INTO plans VALUES (?,?,?,?,?)',
                                (plan_id, hashlib.sha256(token.encode()).hexdigest(), expires, 'prepared', dump(plan)))
                self._audit('prepared', domain, plan_id, plan)
            return {'plan_id': plan_id, 'confirmation_token': token, 'expires_at': expires,
                    **plan, 'warning': 'No change made. Show before/after to the human and obtain explicit approval before apply_change.'}

    def _finish(self, plan_id, plan, state, details):
        with self.db:
            self.db.execute('UPDATE plans SET state=? WHERE id=?', (state, plan_id))
            self._audit(state, plan['domain'], plan_id, details)

    def apply_change(self, plan_id, confirmation_token):
        self._writable()
        with self.lock:
            row = self.db.execute('SELECT * FROM plans WHERE id=?', (plan_id,)).fetchone()
            digest = hashlib.sha256(confirmation_token.encode()).hexdigest()
            if not row or not hmac.compare_digest(row['token_hash'], digest):
                raise SafeError('Invalid plan or confirmation token')
            if row['state'] != 'prepared':
                raise SafeError('Plan is already consumed; do not retry. Check audit and cloud state.')
            if row['expires'] <= self.clock():
                raise SafeError('Plan expired; prepare a new plan')
            plan = json.loads(row['body'])
            self.settings.scope(plan['domain'])
            # Claim durably BEFORE any mutation. A crash leaves executing, never replayable.
            with self.db:
                claimed = self.db.execute("UPDATE plans SET state='executing' WHERE id=? AND state='prepared'", (plan_id,)).rowcount
                if claimed != 1:
                    raise SafeError('Plan was already claimed')
                self._audit('executing', plan['domain'], plan_id, {'operation': plan['operation']})
            try:
                if plan['operation'] == 'add':
                    after = plan['after']
                    rows = self._matching_records(plan['domain'], after['RR'], after['Type'])
                    if self._rrset_hash(rows) != plan['rrset_hash']:
                        raise SafeError('Matching records changed since preparation; prepare again')
                else:
                    current = self.get_record(plan['domain'], plan['record_id'])
                    if current != plan['before']:
                        raise SafeError('Record changed since preparation; prepare again')
            except Exception:
                self._finish(plan_id, plan, 'failed', {'reason': 'precondition check failed; no mutation attempted'})
                raise SafeError('Precondition check failed; no mutation attempted. Query records and prepare again.') from None
            try:
                result = self.backend.mutate(plan['operation'], plan['domain'], plan['record_id'], plan['after'])
            except Exception:
                self._finish(plan_id, plan, 'uncertain', {'reason': 'upstream failed; verify cloud state before any new plan'})
                raise SafeError('Write result uncertain. Never retry this plan; verify Alibaba cloud state first.') from None
            try:
                self._finish(plan_id, plan, 'applied', {'result': result, 'before': plan['before'], 'after': plan['after']})
            except Exception:
                raise SafeError('Cloud accepted the write but local audit finalization failed. Verify cloud state; do not retry.') from None
            return {'state': 'applied', 'plan_id': plan_id, 'result': result,
                    'note': 'API accepted the change. Recursive DNS caches may retain the old answer until TTL expiry.'}

    def list_audit(self, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise SafeError('limit must be between 1 and 100')
        with self.lock:
            placeholders = ','.join('?' for _ in self.settings.domains)
            rows = self.db.execute(f'SELECT * FROM audit WHERE domain IN ({placeholders}) ORDER BY id DESC LIMIT ?',
                                   (*sorted(self.settings.domains), limit)).fetchall()
            return {'events': [{**dict(r), 'details': json.loads(r['details'])} for r in rows]}
