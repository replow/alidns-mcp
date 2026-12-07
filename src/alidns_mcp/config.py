from dataclasses import dataclass
import os
import re


class SafeError(ValueError):
    """Intentionally public error text; never wrap raw SDK exceptions."""


def domain_name(value: str) -> str:
    try:
        value = value.strip().rstrip('.').encode('idna').decode('ascii').lower()
    except (UnicodeError, AttributeError):
        raise SafeError('Invalid domain name') from None
    labels = value.split('.')
    if len(value) > 253 or len(labels) < 2 or any(
        not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels
    ):
        raise SafeError('Use a valid domain name, without wildcard or URL')
    return value


@dataclass(frozen=True)
class Settings:
    token: str
    domains: frozenset[str]
    hosts: tuple[str, ...]
    origins: tuple[str, ...] = ()
    db_path: str = '/data/state.sqlite3'
    read_only: bool = False
    plan_ttl: int = 300
    region: str = 'cn-hangzhou'

    def __post_init__(self):
        if len(self.token) < 32 or self.token.startswith('REPLACE_') or not self.token.isascii() or self.token != self.token.strip() or any(c.isspace() for c in self.token):
            raise SafeError('MCP_AUTH_TOKEN must be at least 32 characters without whitespace')
        if not self.domains or any(domain_name(x) != x for x in self.domains):
            raise SafeError('ALIDNS_ALLOWED_DOMAINS must contain exact, canonical domains')
        if not self.hosts or any('*' in x or '/' in x or not x for x in self.hosts):
            raise SafeError('MCP_ALLOWED_HOSTS must be explicit Host values, without wildcards')
        if any('*' in x or not x.startswith(('https://', 'http://')) for x in self.origins):
            raise SafeError('MCP_ALLOWED_ORIGINS must be exact HTTP(S) origins')
        if not 30 <= self.plan_ttl <= 900:
            raise SafeError('ALIDNS_PLAN_TTL_SECONDS must be between 30 and 900')

    @classmethod
    def from_env(cls):
        def items(key):
            return tuple(v.strip() for v in os.getenv(key, '').split(',') if v.strip())
        ro = os.getenv('ALIDNS_READ_ONLY', 'false').lower()
        if ro not in ('true', 'false'):
            raise SafeError('ALIDNS_READ_ONLY must be true or false')
        return cls(
            token=os.getenv('MCP_AUTH_TOKEN', ''),
            domains=frozenset(domain_name(x) for x in items('ALIDNS_ALLOWED_DOMAINS')),
            hosts=items('MCP_ALLOWED_HOSTS'), origins=items('MCP_ALLOWED_ORIGINS'),
            db_path=os.getenv('ALIDNS_DB_PATH', '/data/state.sqlite3'),
            read_only=ro == 'true', plan_ttl=int(os.getenv('ALIDNS_PLAN_TTL_SECONDS', '300')),
            region=os.getenv('ALIBABA_CLOUD_REGION_ID', 'cn-hangzhou'),
        )

    def scope(self, domain: str) -> str:
        name = domain_name(domain)
        if name not in self.domains:
            raise SafeError('Domain is not in ALIDNS_ALLOWED_DOMAINS')
        return name
