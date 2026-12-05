"""Only explicitly allowed local frontend origins receive CORS access."""
import asyncio
import pytest
from api.main import create_app
from api.config import Settings


@pytest.mark.parametrize('origin,allowed', [
    ('http://localhost:5173', True), ('http://127.0.0.1:5173', True),
    ('http://localhost:4173', True), ('https://untrusted.example', False),
])
def test_cors_preflight(origin, allowed):
    async def run():
        messages = []
        async def receive():
            return {'type': 'http.request', 'body': b''}
        async def send(message):
            messages.append(message)
        await create_app(Settings())({
            'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1',
            'method': 'OPTIONS', 'scheme': 'http', 'path': '/api/v1/captures',
            'query_string': b'', 'root_path': '',
            'headers': [(b'origin', origin.encode()), (b'access-control-request-method', b'POST'),
                        (b'access-control-request-headers', b'content-type')],
        }, receive, send)
        response = next(item for item in messages if item['type'] == 'http.response.start')
        headers = dict(response['headers'])
        assert response['status'] == (200 if allowed else 400)
        assert headers.get(b'access-control-allow-origin') == (origin.encode() if allowed else None)
        assert b'access-control-allow-credentials' not in headers
    asyncio.run(run())
