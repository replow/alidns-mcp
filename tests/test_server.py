from copy import deepcopy

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from starlette.testclient import TestClient

from alidns_mcp.config import Settings
from alidns_mcp.server import create_app

TOKEN = 'test-token-not-a-real-secret-' * 3


class FakeCloud:
    def __init__(self):
        self.writes = 0
        self.record = {'DomainName': 'example.com', 'RecordId': '123', 'RR': 'www',
                       'Type': 'A', 'Value': '192.0.2.1', 'TTL': 600,
                       'Line': 'default', 'Status': 'ENABLE'}

    def list_domains(self, *args):
        return {'TotalCount': 2, 'Domains': {'Domain': [
            {'DomainName': 'example.com'}, {'DomainName': 'forbidden.example'}]}}

    def list_records(self, *args):
        return {'TotalCount': 1, 'DomainRecords': {'Record': [deepcopy(self.record)]}}

    def get_record(self, record_id):
        return deepcopy(self.record)

    def mutate(self, *args):
        self.writes += 1
        return {'RecordId': '123', 'RequestId': 'fake-request'}


@pytest.fixture
def setup(tmp_path):
    cloud = FakeCloud()
    settings = Settings(token=TOKEN, domains=frozenset({'example.com'}),
                        hosts=('testserver',), origins=('https://trusted.example',),
                        db_path=str(tmp_path / 'state.db'))
    return create_app(settings, cloud), cloud


def headers(**extras):
    return {'Authorization': 'Bearer ' + TOKEN,
            'Accept': 'application/json, text/event-stream', **extras}


def rpc(client, method, params=None, ident=1):
    response = client.post('/mcp', headers=headers(), json={
        'jsonrpc': '2.0', 'id': ident, 'method': method, 'params': params or {}})
    assert response.status_code == 200, response.text
    return response.json()


def test_auth_host_origin_health(setup):
    app, cloud = setup
    with TestClient(app) as client:
        assert client.get('/healthz').text == 'ok'
        assert client.post('/mcp').status_code == 401
        assert client.post('/mcp', headers=headers(Host='attacker.example')).status_code == 421
        assert client.post('/mcp', headers=headers(Origin='https://attacker.example')).status_code == 403
        assert client.post('/mcp', headers={'Authorization': 'Bearer wrong'}).status_code == 401
        assert client.post('/mcp', headers=[('Host', 'testserver'), ('Authorization', 'Bearer '+TOKEN),
                                           ('Authorization', 'Bearer '+TOKEN)]).status_code == 401
        assert cloud.writes == 0


def test_mcp_jsonrpc_end_to_end(setup):
    app, cloud = setup
    with TestClient(app) as client:
        result = rpc(client, 'initialize', {'protocolVersion': '2025-03-26',
                     'capabilities': {}, 'clientInfo': {'name': 'offline-test', 'version': '1'}})
        assert result['result']['serverInfo']['name'] == 'AliDNS Private MCP'
        tools = rpc(client, 'tools/list')['result']['tools']
        assert {t['name'] for t in tools} == {'list_domains', 'list_records', 'get_record',
                                            'prepare_change', 'apply_change', 'list_audit'}
        assert next(t for t in tools if t['name'] == 'apply_change')['annotations']['destructiveHint'] is True
        domains = rpc(client, 'tools/call', {'name': 'list_domains', 'arguments': {}})['result']
        assert 'forbidden.example' not in str(domains)
        plan = rpc(client, 'tools/call', {'name': 'prepare_change', 'arguments': {
            'domain': 'example.com', 'operation': 'update', 'record_id': '123',
            'value': '192.0.2.2'}})['result']['structuredContent']
        assert cloud.writes == 0
        # Simulated user approval, using only an offline fake cloud.
        applied = rpc(client, 'tools/call', {'name': 'apply_change', 'arguments': {
            'plan_id': plan['plan_id'], 'confirmation_token': plan['confirmation_token']}})['result']
        assert applied['structuredContent']['state'] == 'applied'
        assert cloud.writes == 1
        denied = rpc(client, 'tools/call', {'name': 'get_record', 'arguments': {
            'domain': 'evil.example', 'record_id': '123'}})['result']
        assert denied['isError'] is True
        assert cloud.writes == 1


@pytest.mark.asyncio
async def test_official_mcp_client_over_asgi(setup):
    app, cloud = setup
    # The actual official MCP client, with an in-process HTTP transport: no sockets/cloud.
    async with app.app.router.lifespan_context(app.app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     headers={'Authorization': 'Bearer '+TOKEN}) as http:
            async with streamable_http_client('http://testserver/mcp', http_client=http) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    assert len(tools.tools) == 6
                    result = await session.call_tool('get_record', {'domain': 'example.com', 'record_id': '123'})
                    assert not result.isError
                    assert result.structuredContent['Value'] == '192.0.2.1'
    assert cloud.writes == 0
