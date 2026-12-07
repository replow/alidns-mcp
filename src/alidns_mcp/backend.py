"""Small allowlisted wrapper over Alibaba's official SDK; no generic RPC tool."""
from alibabacloud_alidns20150109.client import Client
from alibabacloud_alidns20150109 import models as M
from alibabacloud_credentials.client import Client as Credentials
from alibabacloud_tea_openapi.models import Config
from alibabacloud_tea_util.models import RuntimeOptions


class CloudError(Exception):
    """Redacted cloud failure. A write may have reached the upstream."""


class AliDNS:
    def __init__(self, region='cn-hangzhou'):
        self.client = Client(Config(
            credential=Credentials(), region_id=region,
            endpoint='alidns.aliyuncs.com', protocol='https',
            connect_timeout=5000, read_timeout=10000,
        ))

    def _call(self, action, request):
        try:
            # Writes have no idempotency key: never automatically retry them.
            runtime = RuntimeOptions(autoretry=False, max_attempts=1,
                                     connect_timeout=5000, read_timeout=10000)
            response = getattr(self.client, action + '_with_options')(request, runtime)
            return response.body.to_map()
        except Exception:
            # SDK error strings can include request URLs/credentials/record values.
            raise CloudError('AliDNS request failed; inspect Alibaba console and RAM permissions') from None

    def list_domains(self, page_number, page_size):
        return self._call('describe_domains', M.DescribeDomainsRequest(
            page_number=page_number, page_size=page_size))

    def list_records(self, domain, page_number=1, page_size=100, rr_keyword=None, record_type=None):
        return self._call('describe_domain_records', M.DescribeDomainRecordsRequest(
            domain_name=domain, page_number=page_number, page_size=page_size,
            rrkey_word=rr_keyword, type_key_word=record_type, search_mode='COMBINATION'))

    def get_record(self, record_id):
        return self._call('describe_domain_record_info', M.DescribeDomainRecordInfoRequest(record_id=record_id))

    def mutate(self, operation, domain, record_id, after):
        if operation == 'delete':
            return self._call('delete_domain_record', M.DeleteDomainRecordRequest(record_id=record_id))
        if operation == 'set_status':
            return self._call('set_domain_record_status', M.SetDomainRecordStatusRequest(
                record_id=record_id, status={'ENABLE': 'Enable', 'DISABLE': 'Disable'}[after['Status']]))
        args = dict(rr=after['RR'], type=after['Type'], value=after['Value'],
                    ttl=after['TTL'], line=after['Line'], priority=after.get('Priority'))
        if operation == 'add':
            return self._call('add_domain_record', M.AddDomainRecordRequest(domain_name=domain, **args))
        if operation == 'update':
            return self._call('update_domain_record', M.UpdateDomainRecordRequest(record_id=record_id, **args))
        raise ValueError('Unsupported operation')
